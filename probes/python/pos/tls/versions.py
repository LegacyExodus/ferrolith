import ssl
from ssl import PROTOCOL_TLSv1_1, TLSVersion

ssl.SSLContext(ssl.PROTOCOL_TLSv1)
ssl.SSLContext(protocol=PROTOCOL_TLSv1_1)
ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
OLD = {"v3": ssl.PROTOCOL_SSLv3}
context = ssl.create_default_context()
context.minimum_version = ssl.TLSVersion.TLSv1_2
context.maximum_version = TLSVersion.TLSv1_3
context.minimum_version = TLSVersion.MINIMUM_SUPPORTED
connect(ssl_minimum_version=TLSVersion.TLSv1)
if context.minimum_version < TLSVersion.TLSv1_2:
    pass
