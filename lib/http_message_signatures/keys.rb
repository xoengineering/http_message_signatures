require 'openssl'

module HTTPMessageSignatures
  # Key generation and PEM parsing helpers for HTTP Message Signatures.
  #
  # Supports RSA and Ed25519 — the two key types used in the Fediverse.
  module Keys
    module_function

    # Generate an RSA key pair.
    #
    # @param bits [Integer] key size in bits (default: 2048)
    # @return [OpenSSL::PKey::RSA] private key (call .public_key for the public half)
    def generate_rsa bits: 2048
      OpenSSL::PKey::RSA.generate bits
    end

    # Generate an Ed25519 key pair.
    #
    # @return [OpenSSL::PKey::PKey] private key
    def generate_ed25519
      OpenSSL::PKey.generate_key 'ED25519'
    end

    # Parse a PEM-encoded private key.
    #
    # @param pem [String] PEM string
    # @return [OpenSSL::PKey::PKey]
    def parse_private_key pem
      OpenSSL::PKey.read pem
    rescue OpenSSL::PKey::PKeyError => e
      raise KeyError, "Cannot parse private key: #{e.message}"
    end

    # Parse a PEM-encoded public key.
    #
    # @param pem [String] PEM string
    # @return [OpenSSL::PKey::PKey]
    def parse_public_key pem
      OpenSSL::PKey.read pem
    rescue OpenSSL::PKey::PKeyError => e
      raise KeyError, "Cannot parse public key: #{e.message}"
    end

    # Export a key to PEM format.
    #
    # @param key [OpenSSL::PKey::PKey] any OpenSSL key object
    # @param private_key [Boolean] export private key (default: false, exports public)
    # @return [String] PEM string
    def to_pem key, private_key: false
      if private_key
        key.private_to_pem
      else
        key.public_to_pem
      end
    end
  end
end
