RSpec.describe HttpMessageSignatures::RFC9421::SignatureParams do
  describe '.parse' do
    it 'parses a simple covered components list with params' do
      input = '("@method" "@authority" "@path");created=1618884473;keyid="test-key-rsa-pss"'

      params = described_class.parse input

      expect(params.components).to eq %w[@method @authority @path]
      expect(params.created).to eq 1_618_884_473
      expect(params.keyid).to eq 'test-key-rsa-pss'
    end

    it 'parses an empty components list' do
      input = '();created=1618884473;keyid="test-key-rsa-pss";nonce="b3k2pp5k7z-50gnwp.yemd"'

      params = described_class.parse input

      expect(params.components).to eq []
      expect(params.created).to eq 1_618_884_473
      expect(params.nonce).to eq 'b3k2pp5k7z-50gnwp.yemd'
    end

    it 'parses components with parameters' do
      input = '("@authority" "content-digest" "@query-param";name="Pet")' \
              ';created=1618884473;keyid="test-key-rsa-pss"'

      params = described_class.parse input

      expect(params.components.length).to eq 3
      expect(params.components[0]).to eq '@authority'
      expect(params.components[1]).to eq 'content-digest'
      expect(params.components[2]).to be_a HttpMessageSignatures::RFC9421::ComponentIdentifier
      expect(params.components[2].name).to eq '@query-param'
      expect(params.components[2].params).to eq({ 'name' => 'Pet' })
    end

    it 'parses all signature metadata parameters' do
      input = '("@method");created=1618884473;expires=1618884775' \
              ';nonce="abc123";alg="rsa-pss-sha512";keyid="my-key";tag="my-app"'

      params = described_class.parse input

      expect(params.created).to eq 1_618_884_473
      expect(params.expires).to eq 1_618_884_775
      expect(params.nonce).to eq 'abc123'
      expect(params.alg).to eq 'rsa-pss-sha512'
      expect(params.keyid).to eq 'my-key'
      expect(params.tag).to eq 'my-app'
    end

    it 'parses a Signature-Input dictionary with multiple signatures' do
      input = 'sig1=("@method" "@authority");created=1618884473;keyid="key1", ' \
              'sig2=("@path");created=1618884474;keyid="key2"'

      result = described_class.parse_dictionary input

      expect(result.keys).to eq %w[sig1 sig2]
      expect(result['sig1'].components).to eq %w[@method @authority]
      expect(result['sig1'].keyid).to eq 'key1'
      expect(result['sig2'].components).to eq %w[@path]
      expect(result['sig2'].keyid).to eq 'key2'
    end

    it 'raises ParseError for invalid input' do
      expect { described_class.parse 'not-valid' }
        .to raise_error HttpMessageSignatures::ParseError
    end
  end

  describe '#to_s' do
    it 'serializes to a valid Signature-Input value' do
      params = described_class.new(
        components: %w[@method @authority @path],
        created:    1_618_884_473,
        keyid:      'test-key-rsa-pss'
      )

      result = params.to_s

      expect(result).to eq(
        '("@method" "@authority" "@path");created=1618884473;keyid="test-key-rsa-pss"'
      )
    end

    it 'serializes an empty components list' do
      params = described_class.new(
        components: [],
        created:    1_618_884_473,
        keyid:      'test-key-rsa-pss',
        nonce:      'b3k2pp5k7z-50gnwp.yemd'
      )

      result = params.to_s

      expect(result).to eq(
        '();created=1618884473;nonce="b3k2pp5k7z-50gnwp.yemd";keyid="test-key-rsa-pss"'
      )
    end

    it 'serializes component identifiers with parameters' do
      qp = HttpMessageSignatures::RFC9421::ComponentIdentifier.new('@query-param', 'name' => 'Pet')
      params = described_class.new(
        components: ['@authority', 'content-digest', qp],
        created:    1_618_884_473,
        keyid:      'test-key-rsa-pss',
        tag:        'header-example'
      )

      result = params.to_s

      expect(result).to eq(
        '("@authority" "content-digest" "@query-param";name="Pet")' \
        ';created=1618884473;keyid="test-key-rsa-pss";tag="header-example"'
      )
    end

    it 'round-trips through parse' do
      original = '("@method" "@authority" "@path" "content-digest" "content-length" "content-type")' \
                 ';created=1618884473;keyid="test-key-rsa-pss"'

      parsed = described_class.parse original

      expect(parsed.to_s).to eq original
    end
  end
end
