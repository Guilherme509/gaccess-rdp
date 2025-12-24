import logging
import os
import re
import sys
import random
import asyncio
from typing import Dict, Tuple, Optional
from pathlib import Path
from configparser import ConfigParser, ExtendedInterpolation


sys.path.append(os.path.join(os.path.dirname(os.path.abspath(__file__)), "pyrdp"))


from twisted.internet import reactor


from pyrdp.mitm.config import MITMConfig
from pyrdp.core.mitm import MITMServerFactory

from pyrdp.mitm.RDPMITM import RDPMITM
from pyrdp.mitm.SecurityMITM import SecurityMITM
from pyrdp.mitm.FastPathMITM import FastPathMITM
from pyrdp.mitm.AttackerMITM import AttackerMITM
from pyrdp.layer.layer import LayerChainItem

from pyrdp.logging import LOGGER_NAMES
from pyrdp.logging.adapters import SessionLogger
from pyrdp.logging.observers import SecurityLogger, FastPathLogger
from pyrdp.recording import RecordingFastPathObserver

from pyrdp.mitm.state import RDPMITMState

from pyrdp.enum.rdp import NegotiationProtocols
from pyrdp.enum.segmentation import SegmentationPDUType
from pyrdp.enum.player import PlayerPDUType
from pyrdp.enum.mcs import MCSChannelName
from pyrdp.enum.core import ParserMode

from pyrdp.parser import ClientInfoParser

import namesgenerator


logging.basicConfig(
    level=logging.DEBUG,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s',
    handlers=[
        logging.FileHandler("rdp_proxy.log"),
        logging.StreamHandler()
    ]
)
logging.getLogger("pyrdp").setLevel(logging.DEBUG)
logger = logging.getLogger("RDPProxy")

AUTH_DATABASE = {
    "admin": "admin"
}

TARGET_CREDENTIALS = {
    "192.168.1.100": {
        "admin": "serverPass123",
        "user": "userPass123"
    }
}

# Let's add some default targets for testing
DEFAULT_TARGET = "192.168.1.100"
DEFAULT_PORT = 3389
DEFAULT_USERNAME = "admin"
DEFAULT_PASSWORD = "serverPass123"


class DynamicAuthCredentialsProvider:
    def __init__(self, auth_database: Dict, target_credentials: Dict):
        self.auth_database = auth_database
        self.target_credentials = target_credentials
    
    def authenticate(self, username: str, password: str) -> bool:
        if username in self.auth_database:
            return self.auth_database[username] == password
        return False
    
    def parse_alternate_shell(self, shell_command: str) -> Tuple[Optional[str], Optional[str], Optional[int]]:
        """
        Parse alternate shell command to extract target information
        Format: psm /u username /a target_address[:port] /c PSM-RDP
        
        Returns:
            Tuple of (target_address, username, port) or (None, None, None) if parsing fails
        """
        if not shell_command or not shell_command.lower().startswith("psm "):
            return None, None, None
            
        try:
            # Extract target address
            address_match = re.search(r'/a\s+([^\s]+)', shell_command)
            if not address_match:
                return None, None, None
                
            target_address = address_match.group(1)
            target_port = 3390  # Default RDP port
            
            # Check if port is specified
            if ":" in target_address:
                target_address, port_str = target_address.split(":", 1)
                try:
                    target_port = int(port_str)
                except ValueError:
                    target_port = 3390
            
            # Extract username for target
            username_match = re.search(r'/u\s+([^\s]+)', shell_command)
            target_username = username_match.group(1) if username_match else None
            
            return target_address, target_username, target_port
            
        except Exception as e:
            logger.error(f"Failed to parse alternate shell: {str(e)}")
            return None, None, None
    
    def get_target_password(self, target_address: str, target_username: str) -> Optional[str]:
        """Get password for target from credential database"""
        if target_address in self.target_credentials and target_username in self.target_credentials[target_address]:
            return self.target_credentials[target_address][target_username]
        return None
    
    def getCredentials(self, connection_hostname: str, requested_user: str = None, password: str = None, alternate_shell: str = None) -> Optional[Tuple[str, str, str, int]]:
        """
        Process credentials and alternate shell to determine target connection
        
        Args:
            connection_hostname: Requested hostname
            requested_user: Username provided by the client
            password: Password provided by the client
            alternate_shell: Alternate shell command for target info
            
        Returns:
            Tuple of (target_host, target_username, target_password, target_port) or None if authentication fails
        """
        # First validate the credentials for the proxy
        if not requested_user or not password or not self.authenticate(requested_user, password):
            logger.warning(f"Proxy authentication failed for user: {requested_user}")
            return None
        
        # Authentication successful, now extract target information from alternate shell
        logger.info(f"Proxy authentication successful for user: {requested_user}")
        
        if not alternate_shell:
            logger.warning("No alternate shell provided, using default target")
            return DEFAULT_TARGET, DEFAULT_USERNAME, DEFAULT_PASSWORD, DEFAULT_PORT
        
        # Parse the alternate shell command
        target_address, target_username, target_port = self.parse_alternate_shell(alternate_shell)
        
        if not target_address or not target_username:
            logger.warning(f"Invalid alternate shell format: {alternate_shell}, using default target")
            return DEFAULT_TARGET, DEFAULT_USERNAME, DEFAULT_PASSWORD, DEFAULT_PORT
        
        # Get password for target user
        target_password = self.get_target_password(target_address, target_username)
        
        if not target_password:
            logger.warning(f"No credentials found for {target_username}@{target_address}, using default password")
            target_password = "defaultPassword"  # Or return None to fail the connection
        
        logger.info(f"Connecting to target {target_address}:{target_port} as {target_username}")
        return target_address, target_username, target_password, target_port


# Override to set target before connection
class SimpleTargetRDPMITM(RDPMITM):
    def __init__(self, *args, **kwargs):
        self.credentials_provider = kwargs.pop('credentials_provider', None)
        self.target_set = False
        super().__init__(*args, **kwargs)
        logger.debug("SimpleTargetRDPMITM initialized")
        
        # Pre-set the target config to use the default target
        self.config.targetHost = DEFAULT_TARGET
        self.config.targetPort = DEFAULT_PORT
        self.state.credentialsCache = (DEFAULT_USERNAME, DEFAULT_PASSWORD)
        logger.debug(f"Pre-set target to {DEFAULT_TARGET}:{DEFAULT_PORT}")
    
    async def connectToServer(self):
        """
        Override to use preset target info.
        """
        logger.debug(f"Connecting to server {self.config.targetHost}:{self.config.targetPort}")
        return await super().connectToServer()
    
    def buildIOChannel(self, client, server):
        """
        Called when IO Channel is ready to be built.
        """
        logger.debug("Building IO Channel")
        super().buildIOChannel(client, server)
        logger.debug("IO Channel built")


class SimpleTargetMITMServerFactory(MITMServerFactory):
    def __init__(self, config: MITMConfig, credentials_provider: DynamicAuthCredentialsProvider):
        super().__init__(config)
        self.credentials_provider = credentials_provider
        logger.debug("SimpleTargetMITMServerFactory initialized")

    def buildProtocol(self, addr):
        logger.debug(f"Building protocol for {addr}")
        # Create random session ID
        sessionID = f"{namesgenerator.get_random_name()}_{random.randrange(1000000,9999999)}"
        
        # Setup loggers
        mainlogger = logging.getLogger(LOGGER_NAMES.MITM_CONNECTIONS)
        mainlogger = SessionLogger(mainlogger, sessionID)
        crawlerLogger = logging.getLogger(LOGGER_NAMES.CRAWLER)
        crawlerLogger = SessionLogger(crawlerLogger, sessionID)
        
        # Create our custom RDPMITM instance
        rdp_mitm = SimpleTargetRDPMITM(
            mainlogger, 
            crawlerLogger, 
            self.config, 
            credentials_provider=self.credentials_provider
        )
        
        # Get the protocol
        protocol = rdp_mitm.getProtocol()
        
        # Store reference to RDPMITM in the protocol object for debugging
        protocol._rdp = rdp_mitm
        
        return protocol


class SimpleTargetRDPProxy:
    def __init__(self):
        self.listen_host = "0.0.0.0"
        self.listen_port = 3390 
        self.output_dir = "./output"
        self.credentials_provider = DynamicAuthCredentialsProvider(AUTH_DATABASE, TARGET_CREDENTIALS)
        self.server_factory = None
        logger.debug("SimpleTargetRDPProxy initialized")

    def _build_mitm_config(self) -> MITMConfig:
        mitm_config = MITMConfig()
        mitm_config.listenAddress = self.listen_host
        mitm_config.listenPort = self.listen_port
        mitm_config.targetHost = DEFAULT_TARGET  # Pre-set default target
        mitm_config.targetPort = DEFAULT_PORT
        mitm_config.authMethods = NegotiationProtocols.SSL
        mitm_config.outDir = Path(self.output_dir)
        mitm_config.recordReplays = True
        return mitm_config

    def start(self):
        try:
            os.makedirs(self.output_dir, exist_ok=True)
            log_dir = os.path.join(self.output_dir, "logs")
            os.makedirs(log_dir, exist_ok=True)
            mitm_config = self._build_mitm_config()

            self.server_factory = SimpleTargetMITMServerFactory(
                mitm_config, 
                self.credentials_provider
            )

            logger.info(f"Simple Target RDP Proxy started on {self.listen_host}:{self.listen_port}")
            logger.info(f"All connections will be forwarded to {DEFAULT_TARGET}:{DEFAULT_PORT}")

            reactor.listenTCP(self.listen_port, self.server_factory, interface=self.listen_host)
            reactor.run()            

        except Exception as e:
            logger.error(f"Server error: {str(e)}")

        finally:
            self.stop()

    def stop(self):
        if reactor.running:
            reactor.stop()
        logger.info("RDP Proxy stopped")


def main():
    proxy = SimpleTargetRDPProxy()
    try:
        proxy.start()
    except KeyboardInterrupt:
        logger.info("Received keyboard interrupt, shutting down...")
    finally:
        proxy.stop()

if __name__ == "__main__":
    main()