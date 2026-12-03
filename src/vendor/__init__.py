"""Vendored native code.

bc-shamir (Blockchain Commons, BSD-2-Clause-Plus-Patent) and the parts of
bc-crypto-base it needs, compiled into the _shamir extension. Vendored rather
than depended upon: the audited release is frozen, and carrying the sources means
what was audited is what ships.

Provenance, for anyone re-verifying:
  bc-shamir       commit cc574cebb6cc201168df42fb09dfa4d99442c548
  bc-crypto-base  commit b390df8b986944a13cccdde758f4e567fb408d56
  audit           reviews/2021-security-review.pdf, Radically Open Security

Files kept byte for byte from those commits, except: pbkdf2.c/.h and crc32.c/.h
removed (nothing calls them), and their two #include lines in bc-crypto-base.h.
"""
