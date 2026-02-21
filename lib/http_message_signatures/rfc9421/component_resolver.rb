require 'uri'

module HttpMessageSignatures
  module RFC9421
    # Resolves HTTP message component values per RFC 9421 Section 2.
    #
    # Given a component identifier and a message context (method, URL, headers,
    # status), returns the canonicalized component value.
    class ComponentResolver
      # @param method [String, nil] HTTP method (e.g. "POST")
      # @param url [String, URI] Full request URL (e.g. "https://example.com/path?q=1")
      # @param headers [Hash{String => String}] HTTP headers (lowercase keys)
      # @param status [Integer, nil] HTTP response status code
      def initialize method: nil, url: nil, headers: {}, status: nil
        @method  = method
        @uri     = url ? URI.parse(url.to_s) : nil
        @headers = normalize_headers headers
        @status  = status
      end

      # Resolve the value for a component identifier.
      #
      # @param component [String, ComponentIdentifier] Component name or identifier
      # @return [String] Canonicalized component value
      # @raise [ParseError] If the component cannot be resolved
      DERIVED_RESOLVERS = {
        '@method'         => :resolve_method,
        '@target-uri'     => :resolve_target_uri,
        '@authority'      => :resolve_authority,
        '@scheme'         => :resolve_scheme,
        '@request-target' => :resolve_request_target,
        '@path'           => :resolve_path,
        '@query'          => :resolve_query,
        '@query-param'    => :resolve_query_param,
        '@status'         => :resolve_status
      }.freeze

      # Resolve the value for a component identifier.
      #
      # @param component [String, ComponentIdentifier] Component name or identifier
      # @return [String] Canonicalized component value
      # @raise [ParseError] If the component cannot be resolved
      def resolve component
        name   = component.is_a?(ComponentIdentifier) ? component.name : component.to_s
        params = component.is_a?(ComponentIdentifier) ? component.params : {}

        if name.start_with? '@'
          resolve_derived name, params
        else
          resolve_field name
        end
      end

      private

      def normalize_headers headers
        headers.transform_keys(&:downcase)
      end

      def resolve_derived name, params
        resolver = DERIVED_RESOLVERS[name]
        raise ParseError, "Unknown derived component: #{name}" unless resolver

        method(resolver).arity.zero? ? send(resolver) : send(resolver, params)
      end

      def resolve_method
        raise ParseError, '@method requires a request message' unless @method

        @method.to_s
      end

      def resolve_target_uri
        raise ParseError, '@target-uri requires a request URL' unless @uri

        @uri.to_s
      end

      def resolve_authority
        raise ParseError, '@authority requires a request URL' unless @uri

        authority = @uri.host.downcase
        default_port = @uri.scheme == 'https' ? 443 : 80
        authority = "#{authority}:#{@uri.port}" if @uri.port && @uri.port != default_port
        authority
      end

      def resolve_scheme
        raise ParseError, '@scheme requires a request URL' unless @uri

        @uri.scheme.downcase
      end

      def resolve_request_target
        raise ParseError, '@request-target requires a request URL' unless @uri

        target = @uri.path.empty? ? '/' : @uri.path
        target = "#{target}?#{@uri.query}" if @uri.query
        target
      end

      def resolve_path
        raise ParseError, '@path requires a request URL' unless @uri

        @uri.path.empty? ? '/' : @uri.path
      end

      def resolve_query
        raise ParseError, '@query requires a request URL' unless @uri

        "?#{@uri.query || ''}"
      end

      def resolve_query_param params
        raise ParseError, '@query-param requires a request URL' unless @uri
        raise ParseError, '@query-param requires a name parameter' unless params['name']

        target_name = params['name']
        query_string = @uri.query || ''

        # Parse query params per application/x-www-form-urlencoded
        pairs = URI.decode_www_form query_string

        match = pairs.find { |name, _value| name == target_name }
        raise ParseError, "Query parameter not found: #{target_name}" unless match

        # Re-encode the value per the RFC
        URI.encode_www_form_component match[1]
      end

      def resolve_status
        raise ParseError, '@status requires a response message' unless @status

        @status.to_s
      end

      def resolve_field name
        field_name = name.downcase
        value = @headers[field_name]

        raise ParseError, "Header field not found: #{name}" unless value

        # Canonicalize: strip leading/trailing whitespace, collapse internal whitespace
        value.strip.gsub(/\s+/, ' ')
      end
    end
  end
end
