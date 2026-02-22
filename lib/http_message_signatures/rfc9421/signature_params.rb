require 'starry'

module HTTPMessageSignatures
  module RFC9421
    # Represents RFC 9421 signature parameters: the covered components
    # and metadata (created, expires, nonce, alg, keyid, tag).
    #
    # The serialized form is a Structured Fields Inner List with parameters,
    # as defined in RFC 9421 Section 2.3.
    #
    # @example
    #   params = SignatureParams.new(
    #     components: ["@method", "@authority", "@path"],
    #     created: 1618884473,
    #     keyid: "test-key-rsa-pss"
    #   )
    #   params.to_s
    #   # => '("@method" "@authority" "@path");created=1618884473;keyid="test-key-rsa-pss"'
    class SignatureParams
      METADATA_KEYS = %i[created expires nonce alg keyid tag].freeze

      attr_reader :components
      attr_accessor :created, :expires, :nonce, :alg, :keyid, :tag

      def initialize components:, **metadata
        @components = components
        METADATA_KEYS.each { |key| instance_variable_set :"@#{key}", metadata[key] }
      end

      # Parse a Signature-Input member value (an Inner List with parameters).
      #
      # @param input [String] e.g. '("@method" "@authority");created=1618884473;keyid="test-key"'
      # @return [SignatureParams]
      # @raise [ParseError]
      def self.parse input
        list = Starry.parse_list input
        inner_list = list.first

        raise ParseError, "Expected inner list, got #{inner_list.class}" unless inner_list.is_a? Starry::InnerList

        from_inner_list inner_list
      rescue Starry::ParseError => e
        raise ParseError, e.message
      end

      # Parse a full Signature-Input header (Dictionary of labeled inner lists).
      #
      # @param input [String] e.g. 'sig1=("@method");created=123, sig2=("@authority");created=456'
      # @return [Hash{String => SignatureParams}]
      # @raise [ParseError]
      def self.parse_dictionary input
        dict = Starry.parse_dictionary input
        dict.transform_values { |inner_list| from_inner_list inner_list }
      rescue Starry::ParseError => e
        raise ParseError, e.message
      end

      # Serialize to the Signature-Input / @signature-params format.
      #
      # @return [String]
      def to_s
        to_inner_list.to_s
      end

      # Convert to a Starry::InnerList for use in dictionary serialization.
      #
      # @return [Starry::InnerList]
      def to_inner_list
        items = @components.map do |c|
          case c
          when ComponentIdentifier
            Starry::Item.new c.name, c.params
          else
            c.to_s
          end
        end

        params = {}
        METADATA_KEYS.each do |key|
          value = instance_variable_get :"@#{key}"
          params[key.to_s] = value if value
        end

        Starry::InnerList.new items, params
      end

      class << self
        private

        def from_inner_list inner_list
          raise ParseError, "Expected inner list, got #{inner_list.class}" unless inner_list.is_a? Starry::InnerList

          components = inner_list.map { |item| item_to_component item }
          metadata   = extract_metadata inner_list.parameters

          new(components: components, **metadata)
        end

        def item_to_component item
          return item.to_s unless item.is_a? Starry::Item
          return item.value.to_s if item.parameters.empty?

          ComponentIdentifier.new item.value.to_s, item.parameters
        end

        def extract_metadata parameters
          metadata = {}
          parameters.each do |key, value|
            sym = key.to_sym
            metadata[sym] = value if METADATA_KEYS.include? sym
          end
          metadata
        end
      end
    end
  end
end
