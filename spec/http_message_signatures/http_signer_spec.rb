require 'openssl'

RSpec.describe HTTPMessageSignatures::HTTPSigner do
  let(:rsa_key) { OpenSSL::PKey::RSA.generate 2048 }
  let(:ed_key) { OpenSSL::PKey.generate_key 'ED25519' }

  let(:mock_http) do
    Class.new do
      attr_reader :last_request

      def request verb, url, headers: {}, body: nil
        @last_request = { verb: verb, url: url, headers: headers, body: body }
        :response
      end
    end.new
  end

  describe 'cavage mode' do
    subject(:client) do
      described_class.new(
        key_id:      'https://example.com/actor#main-key',
        private_key: rsa_key,
        http:        mock_http
      )
    end

    it 'signs POST requests with Signature header' do
      client.post 'https://remote.example/inbox',
                  headers: { 'Content-Type' => 'application/activity+json' },
                  body:    '{"type":"Follow"}'

      req = mock_http.last_request
      expect(req[:headers]).to have_key 'Signature'
      expect(req[:headers]).to have_key 'Date'
      expect(req[:headers]).to have_key 'Digest'
    end

    it 'signs GET requests without Digest' do
      client.get 'https://remote.example/actor',
                 headers: { 'Accept' => 'application/activity+json' }

      req = mock_http.last_request
      expect(req[:headers]).to have_key 'Signature'
      expect(req[:headers]).not_to have_key 'Digest'
    end

    it 'produces verifiable signatures' do
      client.post 'https://remote.example/inbox',
                  headers: { 'Content-Type' => 'application/activity+json', 'Host' => 'remote.example' },
                  body:    '{"type":"Follow"}'

      req = mock_http.last_request
      verifier = HTTPMessageSignatures::Cavage::Verifier.new clock_skew: nil

      result = verifier.verify(
        method:  'POST',
        path:    '/inbox',
        headers: req[:headers],
        body:    req[:body]
      ) { rsa_key.public_key }

      expect(result).to be true
    end

    it 'adds Host header if missing' do
      client.get 'https://remote.example/actor'

      req = mock_http.last_request
      expect(req[:headers]['Host']).to eq 'remote.example'
    end

    it 'returns the http response' do
      result = client.get 'https://remote.example/actor'
      expect(result).to eq :response
    end
  end

  describe 'rfc9421 mode' do
    subject(:client) do
      described_class.new(
        key_id:      'my-ed25519-key',
        private_key: ed_key,
        mode:        :rfc9421,
        algorithm:   'ed25519',
        http:        mock_http
      )
    end

    it 'signs requests with Signature-Input and Signature headers' do
      client.post 'https://remote.example/inbox',
                  headers: { 'Content-Type' => 'application/activity+json' },
                  body:    '{"type":"Follow"}'

      req = mock_http.last_request
      expect(req[:headers]).to have_key 'Signature-Input'
      expect(req[:headers]).to have_key 'Signature'
    end

    it 'produces verifiable signatures' do
      client.post 'https://remote.example/inbox',
                  headers: { 'Content-Type' => 'application/activity+json', 'Host' => 'remote.example' },
                  body:    '{"type":"Follow"}'

      req = mock_http.last_request
      verifier = HTTPMessageSignatures::RFC9421::Verifier.new
      pub_key = OpenSSL::PKey.read ed_key.public_to_pem

      result = verifier.verify(
        method:  'POST',
        url:     'https://remote.example/inbox',
        headers: req[:headers]
      ) { |_key_id, _alg| pub_key }

      expect(result.verified).to be true
      expect(result.key_id).to eq 'my-ed25519-key'
    end

    it 'uses custom covered_components' do
      custom_client = described_class.new(
        key_id:             'my-key',
        private_key:        ed_key,
        mode:               :rfc9421,
        algorithm:          'ed25519',
        covered_components: %w[@method @path],
        http:               mock_http
      )

      custom_client.get 'https://remote.example/actor'

      req = mock_http.last_request
      expect(req[:headers]['Signature-Input']).to include('@method')
      expect(req[:headers]['Signature-Input']).to include('@path')
      expect(req[:headers]['Signature-Input']).not_to include('@authority')
    end
  end

  describe 'HTTP verb methods' do
    subject(:client) do
      described_class.new(
        key_id:      'test-key',
        private_key: rsa_key,
        http:        mock_http
      )
    end

    %i[get head delete post put patch].each do |verb|
      it "supports #{verb}" do
        client.send verb, 'https://example.com/test'
        expect(mock_http.last_request[:verb]).to eq verb
      end
    end
  end

  describe 'invalid mode' do
    it 'raises ArgumentError' do
      client = described_class.new(
        key_id:      'test',
        private_key: rsa_key,
        mode:        :invalid,
        http:        mock_http
      )

      expect { client.get 'https://example.com' }.to raise_error ArgumentError, /Unknown signing mode/
    end
  end
end
