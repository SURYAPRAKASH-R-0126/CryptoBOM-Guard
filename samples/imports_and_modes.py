from hashlib import md5 as legacy_md5
import hashlib
import ssl

legacy_md5(b"direct-import")
hashlib.new("sha1", b"dynamic-hash")
AES.new(b"0123456789abcdef", AES.MODE_ECB)
ctx = ssl.SSLContext(ssl.PROTOCOL_TLSv1_1)
