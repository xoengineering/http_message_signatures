module HttpMessageSignatures
  module Cavage
    # Parses and serializes draft-cavage Signature headers.
    #
    # The Signature header format is:
    #   keyId="...",algorithm="...",headers="...",signature="..."
    #
    # @example Parsing
    #   sig = SignatureHeader.parse(request.headers['Signature'])
    #   sig.key_id    # => "https://example.com/users/alice#main-key"
    #   sig.algorithm # => "rsa-sha256"
    #   sig.headers   # => ["(request-target)", "host", "date"]
    #   sig.signature # => "base64..."
    #
    # @example Building
    #   sig = SignatureHeader.new(key_id: "...", algorithm: "rsa-sha256", headers: [...], signature: "...")
    #   sig.to_s # => 'keyId="...",algorithm="...",headers="...",signature="..."'
    class SignatureHeader
      attr_reader :key_id, :algorithm, :headers, :signature

      def initialize key_id:, algorithm:, headers:, signature:
        @key_id    = key_id
        @algorithm = algorithm
        @headers   = headers
        @signature = signature
      end

      # Parse a Signature header string into a SignatureHeader object.
      #
      # @param header [String] the raw Signature header value
      # @return [SignatureHeader]
      # @raise [ParseError] if the header is missing required fields
      def self.parse header
        raise ParseError, 'Signature header is empty' if header.nil? || header.strip.empty?

        params = parse_params header.delete_prefix('Signature ')

        raise ParseError, 'Missing required field: keyId' unless params.key? 'keyId'
        raise ParseError, 'Missing required field: signature' unless params.key? 'signature'

        new(
          key_id:    params['keyId'],
          algorithm: params.fetch('algorithm', 'hs2019'),
          headers:   params.key?('headers') ? params['headers'].split : ['date'],
          signature: params['signature']
        )
      end

      # Serialize to a Signature header string.
      #
      # @return [String]
      def to_s
        format(
          'keyId="%<key_id>s",algorithm="%<algorithm>s",headers="%<headers>s",signature="%<signature>s"',
          key_id:    @key_id,
          algorithm: @algorithm,
          headers:   @headers.join(' '),
          signature: @signature
        )
      end

      class << self
        private

        # Parse key="value" pairs, handling commas inside quoted values.
        def parse_params header
          params = {}
          scanner = StringScanner.new header.strip

          until scanner.eos?
            scanner.skip(/\s*,?\s*/)
            break if scanner.eos?

            key = scan_key scanner
            scanner.skip(/\s*=\s*/)
            value = scan_quoted_value scanner, key

            params[key] = value
          end

          params
        end

        def scan_key scanner
          key = scanner.scan(/[a-zA-Z]+/)
          raise ParseError, "Expected parameter name at position #{scanner.pos}" unless key

          key
        end

        def scan_quoted_value scanner, key
          raise ParseError, "Expected quoted value for #{key} at position #{scanner.pos}" unless scanner.skip(/"/)

          value = +''
          until scanner.eos?
            chunk = scanner.scan(/[^"\\]+/)
            value << chunk if chunk

            if scanner.peek(1) == '\\'
              scanner.getch
              value << scanner.getch
            elsif scanner.peek(1) == '"'
              scanner.getch
              break
            end
          end
          value
        end
      end
    end
  end
end
