require 'openssl'
require 'base64'
require 'time'

module HttpMessageSignatures
  module Cavage
    # Signs outgoing HTTP requests using draft-cavage HTTP signatures.
    #
    # @example
    #   key = OpenSSL::PKey::RSA.generate(2048)
    #   signer = Signer.new(key_id: "https://example.com/users/alice#main-key", private_key: key)
    #   signed_headers = signer.sign(method: "POST", path: "/inbox", headers: headers, body: body)
    class Signer
      DEFAULT_POST_HEADERS = %w[(request-target) host date digest content-type].freeze
      DEFAULT_GET_HEADERS  = %w[(request-target) host date].freeze

      attr_reader :key_id, :private_key

      def initialize key_id:, private_key:
        @key_id      = key_id
        @private_key = private_key
      end

      # Sign a request and return the headers with Signature added.
      #
      # @param method [String] HTTP method
      # @param path [String] request path
      # @param headers [Hash] request headers
      # @param body [String, nil] request body
      # @param signed_headers [Array<String>, nil] headers to sign (defaults based on method)
      # @return [Hash] headers with Signature (and possibly Digest, Date) added
      def sign method:, path:, headers:, body: nil, signed_headers: nil
        result = headers.dup
        result['Date'] ||= Time.now.httpdate

        add_digest result, body

        signed_headers ||= default_signed_headers method, body
        signing_string = SigningString.build(method: method, path: path, signed_headers: signed_headers, headers: result)
        signature = compute_signature signing_string

        sig_header = SignatureHeader.new(
          key_id:    @key_id,
          algorithm: 'rsa-sha256',
          headers:   signed_headers,
          signature: signature
        )

        result['Signature'] = sig_header.to_s
        result
      end

      private

      def add_digest headers, body
        return if body.nil? || body.empty?
        return if headers.key? 'Digest'

        digest = OpenSSL::Digest::SHA256.digest body
        headers['Digest'] = "SHA-256=#{Base64.strict_encode64(digest)}"
      end

      def compute_signature signing_string
        raw = @private_key.sign 'SHA256', signing_string
        Base64.strict_encode64 raw
      end

      def default_signed_headers method, body
        if body && !body.empty? && method.upcase == 'POST'
          DEFAULT_POST_HEADERS
        else
          DEFAULT_GET_HEADERS
        end
      end
    end
  end
end
