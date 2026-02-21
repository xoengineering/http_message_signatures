require 'openssl'
require 'base64'
require 'time'

module HttpMessageSignatures
  module Cavage
    # Verifies incoming HTTP request signatures using draft-cavage.
    #
    # @example Basic usage
    #   verifier = Verifier.new
    #   verifier.verify(method: "POST", path: "/inbox", headers: headers, body: body) do |key_id|
    #     fetch_public_key(key_id) # return an OpenSSL::PKey
    #   end
    #   # => true or false
    #
    # @example Custom clock skew window (5 minutes)
    #   verifier = Verifier.new(clock_skew: 300)
    #
    # @example Disable Date freshness check
    #   verifier = Verifier.new(clock_skew: nil)
    class Verifier
      DEFAULT_CLOCK_SKEW = 43_200 # 12 hours in seconds

      # @param clock_skew [Integer, nil] max allowed age of Date header in seconds (default 12h, nil to disable)
      def initialize clock_skew: DEFAULT_CLOCK_SKEW
        @clock_skew = clock_skew
      end

      # Verify a request signature. Returns true/false.
      #
      # @param method [String] HTTP method
      # @param path [String] request path
      # @param headers [Hash] request headers (must include Signature)
      # @param body [String, nil] request body
      # @yield [key_id] block that resolves a key_id to an OpenSSL public key
      # @return [Boolean]
      # @raise [VerificationError] if the Signature header is missing
      # @raise [KeyError] if the key resolver returns nil
      def verify method:, path:, headers:, body: nil
        sig = parse_signature headers
        return false unless digest_valid? headers, body
        return false unless date_fresh? headers

        public_key = resolve_key(sig.key_id) { yield sig.key_id }
        raw_signature = Base64.strict_decode64 sig.signature
        algorithm = algorithm_for sig.algorithm

        # Try verification with the full path first, then fall back to path
        # without query string. Mastodon and some other implementations omit
        # the query string from (request-target) when signing.
        paths_to_try(path).any? do |candidate_path|
          signing_string = SigningString.build(
            method:         method,
            path:           candidate_path,
            signed_headers: sig.headers,
            headers:        headers
          )
          public_key.verify algorithm, raw_signature, signing_string
        end
      end

      # Verify a request signature. Raises on failure.
      #
      # @raise [VerificationError] if the signature is invalid
      def verify!(**, &)
        return true if verify(**, &)

        raise VerificationError, 'Invalid signature: verification failed'
      end

      private

      def parse_signature headers
        raw = headers['Signature'] || headers['signature']
        raise VerificationError, 'Missing Signature header' unless raw

        SignatureHeader.parse raw
      end

      def resolve_key key_id
        public_key = yield key_id
        raise KeyError, "Could not resolve public key for key_id: #{key_id}" unless public_key

        public_key
      end

      def digest_valid? headers, body
        digest_header = headers['Digest'] || headers['digest']
        return true unless digest_header
        return true if body.nil?

        expected = Base64.strict_encode64(OpenSSL::Digest::SHA256.digest(body))
        extract_sha256(digest_header) == expected
      end

      def extract_sha256 digest_header
        digest_header.split(',').each do |part|
          algorithm, value = part.strip.split('=', 2)
          return value if algorithm.casecmp('SHA-256').zero?
        end
        nil
      end

      def date_fresh? headers
        return true if @clock_skew.nil?

        date_value = headers['Date'] || headers['date']
        return true unless date_value

        request_time = Time.httpdate date_value
        (Time.now - request_time).abs <= @clock_skew
      end

      def paths_to_try path
        base = path.split('?', 2).first
        base == path ? [path] : [path, base]
      end

      def algorithm_for algorithm
        case algorithm
        when 'rsa-sha256', 'hs2019' then 'SHA256'
        when 'rsa-sha512' then 'SHA512'
        end
      end
    end
  end
end
