"""HoneyBadgerMPC: Confidentiality Layer for Consortium Blockchains."""

import logging.config
import os
import yaml
import sys
with open(os.path.join(os.path.dirname(__file__), "logging.yaml"), "r") as f:
    os.makedirs("benchmark-logs", exist_ok=True)
    logging_config = yaml.safe_load(f.read())
    logging.config.dictConfig(logging_config)
    logging.getLogger("asyncio").setLevel(logging.WARNING)

# Skip loading the config for tests since the would have different values for sys.argv.
if "pytest" not in sys.modules:
    from honeybadgermpc.config import HbmpcConfig

    HbmpcConfig.load_config()
