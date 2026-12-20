# OpenSSL without assembly code: the toolchain has no OpenSSL. The executable uses only
# libcrypto. The build removes the protocols and algorithms that saml-glovebox and xmlsec do
# not use. The build keeps RSA (PKCS #1 v1.5, PSS and OAEP), EC (ECDSA and ECDH), AES,
# Triple DES, the SHA-1 and SHA-2 digests, X.509, PEM and the SSKDF key derivation. The
# legacy provider is kept for Triple DES. OpenSSL keeps MD5 because its PEM code uses
# EVP_md5. xmlsec disables MD5.
# The build also removes RFC 3779 address extensions, socket BIOs, async jobs, secure memory,
# threads, tracing, console UI, automatic openssl.cnf loading and automatic error strings.
OPENSSL_VERSION := 4.1.1
OPENSSL_SHA256 := cb6a1080edd2f71fd0cf785d57df479fe67998aa166151f407cb50e50db8fc62
OPENSSL_URL ?= https://github.com/openssl/openssl/releases/download/openssl-$(OPENSSL_VERSION)/openssl-$(OPENSSL_VERSION).tar.gz

DEPS += openssl
openssl: $(DEPS_BUILT)/openssl
$(DEPS_BUILT)/openssl: $(DEPS_DIR)deps/openssl.mk
	$(call fetch,openssl,$(OPENSSL_URL),$(OPENSSL_SHA256))
	cd "$(DEPS_WORK)/openssl" && ./Configure linux-generic64 \
	  no-asm no-shared no-module no-dso no-tests no-docs no-apps \
	  no-autoload-config no-autoerrinit no-async no-rfc3779 no-sock \
	  no-secure-memory no-threads no-trace no-ui-console \
	  no-zlib no-brotli no-zstd \
	  no-tls no-dtls no-quic no-cmp no-http no-ocsp no-ktls no-sctp no-srp no-srtp \
	  no-argon2 no-aria no-bf no-blake2 no-camellia no-cast no-chacha no-cmac \
	  no-cms no-comp no-ct no-dh no-dsa no-ec2m no-fips no-gost no-hmac-drbg-kdf \
	  no-idea no-ikev2kdf no-kbkdf no-krb5kdf no-lms \
	  no-md2 no-md4 no-mdc2 no-ml-dsa no-ml-kem \
	  no-ocb no-poly1305 no-psk no-pvkkdf no-rc2 no-rc4 no-rc5 \
	  no-rmd160 no-scrypt no-seed no-siphash no-siv no-slh-dsa \
	  no-sm2 no-sm3 no-sm4 no-snmpkdf no-srtpkdf no-sshkdf no-ts \
	  no-whirlpool no-x942kdf no-x963kdf \
	  --prefix="$(DEPS_PREFIX)" --libdir=lib
	$(MAKE) -C "$(DEPS_WORK)/openssl"
	$(MAKE) -C "$(DEPS_WORK)/openssl" install_sw
	$(call built,openssl)
