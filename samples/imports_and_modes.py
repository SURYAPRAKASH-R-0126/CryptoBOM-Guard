from hashlib import md5 as legacy_md5
import hashlib
import ssl

legacy_md5(b"direct-import")
hashlib.new("sha256", b"dynamic-hash")
AES.new(b"0123456789abcdef", AES.MODE_GCM)
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT  # enforce minimum_version = ssl.TLSVersion.TLSv1_3)
