__version__ = "1.0.0-rc2"

import logging

# httpx logs every request with its full URL at INFO. A Slack or Teams webhook URL is itself a secret, so keep
# those lines out of the log (NFR-11); failures are logged by SBOMinator with the host name only.
logging.getLogger("httpx").setLevel(logging.WARNING)
