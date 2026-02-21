RSpec.describe HttpMessageSignatures::RFC9421::SignatureBase do
  describe '.create' do
    it 'builds the signature base from RFC 9421 Figure 1' do
      params = HttpMessageSignatures::RFC9421::SignatureParams.new(
        components: %w[@method @authority @path content-digest content-length content-type],
        created:    1_618_884_473,
        keyid:      'test-key-rsa-pss'
      )

      base = described_class.create(
        signature_params: params,
        method:           'POST',
        url:              'https://example.com/foo?param=Value&Pet=dog',
        headers:          {
          'Host'           => 'example.com',
          'Date'           => 'Tue, 20 Apr 2021 02:07:55 GMT',
          'Content-Type'   => 'application/json',
          'Content-Digest' => 'sha-512=:WZDPaVn/7XgHaAy8pmojAkGWoRx2UFChF41A2svX+' \
                              'TaPm+AbwAgBWnrIiYllu7BNNyealdVLvRwEmTHWXvJwew==:',
          'Content-Length' => '18'
        }
      )

      expected = <<~BASE.chomp
        "@method": POST
        "@authority": example.com
        "@path": /foo
        "content-digest": sha-512=:WZDPaVn/7XgHaAy8pmojAkGWoRx2UFChF41A2svX+TaPm+AbwAgBWnrIiYllu7BNNyealdVLvRwEmTHWXvJwew==:
        "content-length": 18
        "content-type": application/json
        "@signature-params": ("@method" "@authority" "@path" "content-digest" "content-length" "content-type");created=1618884473;keyid="test-key-rsa-pss"
      BASE

      expect(base).to eq expected
    end

    it 'builds signature base with empty covered components' do
      params = HttpMessageSignatures::RFC9421::SignatureParams.new(
        components: [],
        created:    1_618_884_473,
        keyid:      'test-key-rsa-pss'
      )

      base = described_class.create(
        signature_params: params,
        method:           'GET',
        url:              'https://example.com/',
        headers:          {}
      )

      expect(base).to eq(
        '"@signature-params": ();created=1618884473;keyid="test-key-rsa-pss"'
      )
    end

    it 'builds signature base with @query-param component' do
      qp = HttpMessageSignatures::RFC9421::ComponentIdentifier.new('@query-param', 'name' => 'Pet')
      params = HttpMessageSignatures::RFC9421::SignatureParams.new(
        components: ['@method', qp],
        created:    1_618_884_473,
        keyid:      'test-key'
      )

      base = described_class.create(
        signature_params: params,
        method:           'GET',
        url:              'https://example.com/path?Pet=dog',
        headers:          {}
      )

      expected = <<~BASE.chomp
        "@method": GET
        "@query-param";name="Pet": dog
        "@signature-params": ("@method" "@query-param";name="Pet");created=1618884473;keyid="test-key"
      BASE

      expect(base).to eq expected
    end

    it 'raises on duplicate component identifiers' do
      params = HttpMessageSignatures::RFC9421::SignatureParams.new(
        components: %w[@method @method],
        created:    1_618_884_473,
        keyid:      'test-key'
      )

      expect do
        described_class.create(
          signature_params: params,
          method:           'GET',
          url:              'https://example.com/',
          headers:          {}
        )
      end.to raise_error HttpMessageSignatures::ParseError, /Duplicate/
    end

    it 'builds signature base for a response with @status' do
      params = HttpMessageSignatures::RFC9421::SignatureParams.new(
        components: %w[@status content-type],
        created:    1_618_884_473,
        keyid:      'test-key'
      )

      base = described_class.create(
        signature_params: params,
        status:           200,
        headers:          { 'Content-Type' => 'application/json' }
      )

      expected = <<~BASE.chomp
        "@status": 200
        "content-type": application/json
        "@signature-params": ("@status" "content-type");created=1618884473;keyid="test-key"
      BASE

      expect(base).to eq expected
    end
  end
end
