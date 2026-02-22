module HTTPMessageSignatures
  module RFC9421
    # Represents a component identifier with optional parameters.
    #
    # A component identifier names a message component (e.g. "@method", "content-type")
    # and may include parameters (e.g. "@query-param";name="Pet").
    #
    # @example Simple identifier
    #   ComponentIdentifier.new("@method")
    #
    # @example With parameters
    #   ComponentIdentifier.new("@query-param", "name" => "Pet")
    class ComponentIdentifier
      attr_reader :name, :params

      def initialize name, params = {}
        @name   = name
        @params = params
      end

      # Is this a derived component (starts with @)?
      def derived?
        @name.start_with? '@'
      end

      # Serialize as an sf-string with parameters.
      #
      # @return [String] e.g. '"@query-param";name="Pet"'
      def to_s
        result = "\"#{@name}\""
        @params.each do |key, value|
          result += if value == true
                      ";#{key}"
                    else
                      ";#{key}=\"#{value}\""
                    end
        end
        result
      end

      def == other
        case other
        when String
          @params.empty? && @name == other
        when ComponentIdentifier
          @name == other.name && @params == other.params
        else
          false
        end
      end

      def eql? other
        self == other
      end

      def hash
        [@name, @params].hash
      end
    end
  end
end
