require 'openssl'

module HttpMessageSignatures
  module RFC9421
    # Algorithm implementations for RFC 9421 Section 3.3.
    module Algorithms
      # RSA-PSS using SHA-512 (Section 3.3.1)
      module RsaPssSha512
        ALG_NAME = 'rsa-pss-sha512'.freeze
        PADDING_OPTS = {
          'rsa_padding_mode' => 'pss',
          'rsa_pss_saltlen'  => '64',
          'rsa_mgf1_md'      => 'SHA512'
        }.freeze

        module_function

        def sign private_key, data
          private_key.sign 'SHA512', data, PADDING_OPTS
        end

        def verify public_key, signature, data
          public_key.verify 'SHA512', signature, data, PADDING_OPTS
        rescue OpenSSL::PKey::PKeyError
          false
        end
      end

      # RSASSA-PKCS1-v1_5 using SHA-256 (Section 3.3.2)
      module RsaV15Sha256
        ALG_NAME = 'rsa-v1_5-sha256'.freeze

        module_function

        def sign private_key, data
          private_key.sign 'SHA256', data
        end

        def verify public_key, signature, data
          public_key.verify 'SHA256', signature, data
        rescue OpenSSL::PKey::PKeyError
          false
        end
      end

      # HMAC using SHA-256 (Section 3.3.3)
      module HmacSha256
        ALG_NAME = 'hmac-sha256'.freeze

        module_function

        def sign key, data
          OpenSSL::HMAC.digest 'SHA256', key, data
        end

        def verify key, signature, data
          expected = sign key, data
          OpenSSL.fixed_length_secure_compare signature, expected
        rescue ArgumentError
          false
        end
      end

      # ECDSA using curve P-256 and SHA-256 (Section 3.3.4)
      # Signatures are raw r||s (64 bytes), not DER-encoded.
      module EcdsaP256Sha256
        ALG_NAME = 'ecdsa-p256-sha256'.freeze
        COORD_SIZE = 32

        module_function

        def sign private_key, data
          der_sig = private_key.sign 'SHA256', data
          der_to_raw der_sig, COORD_SIZE
        end

        def verify public_key, signature, data
          der_sig = raw_to_der signature, COORD_SIZE
          public_key.verify 'SHA256', der_sig, data
        rescue OpenSSL::PKey::PKeyError, OpenSSL::ASN1::ASN1Error
          false
        end

        def der_to_raw der_sig, coord_size
          asn1 = OpenSSL::ASN1.decode der_sig
          r = asn1.value[0].value
          s = asn1.value[1].value
          r.to_s(2).rjust(coord_size, "\x00") + s.to_s(2).rjust(coord_size, "\x00")
        end

        def raw_to_der raw_sig, coord_size
          r_bytes = raw_sig[0, coord_size]
          s_bytes = raw_sig[coord_size, coord_size]
          r = OpenSSL::BN.new r_bytes, 2
          s = OpenSSL::BN.new s_bytes, 2
          OpenSSL::ASN1::Sequence.new([
                                        OpenSSL::ASN1::Integer.new(r),
                                        OpenSSL::ASN1::Integer.new(s)
                                      ]).to_der
        end
      end

      # ECDSA using curve P-384 and SHA-384 (Section 3.3.5)
      # Signatures are raw r||s (96 bytes), not DER-encoded.
      module EcdsaP384Sha384
        ALG_NAME = 'ecdsa-p384-sha384'.freeze
        COORD_SIZE = 48

        module_function

        def sign private_key, data
          der_sig = private_key.sign 'SHA384', data
          EcdsaP256Sha256.der_to_raw der_sig, COORD_SIZE
        end

        def verify public_key, signature, data
          der_sig = EcdsaP256Sha256.raw_to_der signature, COORD_SIZE
          public_key.verify 'SHA384', der_sig, data
        rescue OpenSSL::PKey::PKeyError, OpenSSL::ASN1::ASN1Error
          false
        end
      end

      # Ed25519 (Section 3.3.6)
      module Ed25519
        ALG_NAME = 'ed25519'.freeze

        module_function

        def sign private_key, data
          private_key.sign nil, data
        end

        def verify public_key, signature, data
          public_key.verify nil, signature, data
        rescue OpenSSL::PKey::PKeyError
          false
        end
      end

      REGISTRY = {
        'rsa-pss-sha512'    => RsaPssSha512,
        'rsa-v1_5-sha256'   => RsaV15Sha256,
        'hmac-sha256'       => HmacSha256,
        'ecdsa-p256-sha256' => EcdsaP256Sha256,
        'ecdsa-p384-sha384' => EcdsaP384Sha384,
        'ed25519'           => Ed25519
      }.freeze

      def self.resolve name
        REGISTRY[name] || raise(ParseError, "Unknown algorithm: #{name}")
      end
    end
  end
end
