require 'rack'
require 'rack/test'
require 'openssl'

RSpec.describe HTTPMessageSignatures::RackMiddleware do
  include Rack::Test::Methods

  let(:inner_app) { ->(_env) { [200, { 'content-type' => 'text/plain' }, ['OK']] } }
  let(:rsa_key) { OpenSSL::PKey::RSA.generate 2048 }

  let(:key_resolver) { ->(_key_id) { rsa_key.public_key } }

  let(:app) do
    resolver = key_resolver
    described_class.new(inner_app) { |key_id| resolver.call key_id }
  end

  def sign_cavage_request method, path, headers, body
    signer = HTTPMessageSignatures::Cavage::Signer.new(
      key_id:      'https://example.com/actor#main-key',
      private_key: rsa_key
    )
    signer.sign method: method, path: path, headers: headers, body: body
  end

  describe 'unsigned requests' do
    it 'passes through unsigned requests' do
      get '/'
      expect(last_response.status).to eq 200
      expect(last_response.body).to eq 'OK'
    end
  end

  describe 'draft-cavage verification' do
    it 'verifies a valid signed POST' do
      body = '{"type":"Follow"}'
      headers = {
        'Host'         => 'example.com',
        'Content-Type' => 'application/activity+json'
      }
      signed = sign_cavage_request 'POST', '/inbox', headers, body

      rack_env = signed.transform_keys { |k| "HTTP_#{k.upcase.tr('-', '_')}" }
                       .merge('CONTENT_TYPE' => 'application/activity+json')
      post '/inbox', body, rack_env

      expect(last_response.status).to eq 200
    end

    it 'returns 401 for an invalid signature' do
      body = '{"type":"Follow"}'
      headers = {
        'Host'         => 'example.com',
        'Content-Type' => 'application/activity+json'
      }
      signed = sign_cavage_request 'POST', '/inbox', headers, body
      # Tamper with the signature
      signed['Signature'] = signed['Signature'].gsub(/signature="[^"]+"/, 'signature="dGFtcGVyZWQ="')

      rack_env = signed.transform_keys { |k| "HTTP_#{k.upcase.tr('-', '_')}" }
                       .merge('CONTENT_TYPE' => 'application/activity+json')
      post '/inbox', body, rack_env

      expect(last_response.status).to eq 401
    end
  end

  describe 'RFC 9421 verification' do
    let(:ed_key) { OpenSSL::PKey.generate_key 'ED25519' }
    let(:key_resolver) { ->(_key_id) { OpenSSL::PKey.read ed_key.public_to_pem } }

    it 'verifies a valid RFC 9421 signed request' do
      signer = HTTPMessageSignatures::RFC9421::Signer.new(
        key:                ed_key,
        key_id:             'test-ed25519',
        algorithm:          'ed25519',
        covered_components: %w[@method @authority @path content-type]
      )

      headers = signer.sign(
        method:  'POST',
        url:     'http://example.org/inbox',
        headers: { 'Content-Type' => 'application/activity+json', 'Host' => 'example.org' }
      )

      rack_env = headers.transform_keys { |k| "HTTP_#{k.upcase.tr('-', '_')}" }
      rack_env['CONTENT_TYPE'] = 'application/activity+json'

      post 'http://example.org/inbox', '', rack_env

      expect(last_response.status).to eq 200
    end
  end

  describe 'path filtering' do
    let(:app) do
      resolver = key_resolver
      described_class.new(inner_app, paths: ['/inbox']) { |key_id| resolver.call key_id }
    end

    it 'skips verification for non-matching paths' do
      get '/other'
      expect(last_response.status).to eq 200
    end

    it 'verifies matching paths' do
      post '/inbox', '{}', 'HTTP_SIGNATURE' => 'garbage'
      expect(last_response.status).to eq 401
    end
  end

  describe 'custom on_failure handler' do
    let(:app) do
      resolver = key_resolver
      handler = ->(_env, _error) { [403, { 'content-type' => 'text/plain' }, ['Forbidden']] }
      described_class.new(inner_app, on_failure: handler) { |key_id| resolver.call key_id }
    end

    it 'uses the custom handler' do
      post '/inbox', '{}', 'HTTP_SIGNATURE' => 'garbage'
      expect(last_response.status).to eq 403
      expect(last_response.body).to eq 'Forbidden'
    end
  end

  describe 'env enrichment' do
    it 'sets http_signature.verified on success' do
      captured_env = nil
      capturing_app = lambda do |env|
        captured_env = env
        [200, {}, ['OK']]
      end

      resolver = key_resolver
      middleware = described_class.new(capturing_app) { |key_id| resolver.call key_id }

      body = '{"type":"Follow"}'
      headers = {
        'Host'         => 'example.com',
        'Content-Type' => 'application/activity+json'
      }
      signed = sign_cavage_request 'POST', '/inbox', headers, body

      rack_env = Rack::MockRequest.env_for(
        '/inbox',
        method: 'POST',
        input:  body
      )
      signed.each { |k, v| rack_env["HTTP_#{k.upcase.tr('-', '_')}"] = v }

      middleware.call rack_env

      expect(captured_env['http_signature.verified']).to be true
    end
  end
end
