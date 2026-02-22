RSpec.describe HTTPMessageSignatures::RFC9421::ComponentResolver do
  subject(:resolver) do
    described_class.new(
      method:  'POST',
      url:     'https://example.com/foo?param=Value&Pet=dog',
      headers: {
        'Host'           => 'example.com',
        'Date'           => 'Tue, 20 Apr 2021 02:07:55 GMT',
        'Content-Type'   => 'application/json',
        'Content-Length' => '18',
        'Content-Digest' => 'sha-512=:WZDPaVn/7XgHaAy8pmojAkGWoRx2UFChF41A2svX+' \
                            'TaPm+AbwAgBWnrIiYllu7BNNyealdVLvRwEmTHWXvJwew==:'
      }
    )
  end

  describe '#resolve derived components' do
    it 'resolves @method' do
      expect(resolver.resolve('@method')).to eq 'POST'
    end

    it 'resolves @target-uri' do
      expect(resolver.resolve('@target-uri')).to eq 'https://example.com/foo?param=Value&Pet=dog'
    end

    it 'resolves @authority' do
      expect(resolver.resolve('@authority')).to eq 'example.com'
    end

    it 'resolves @scheme' do
      expect(resolver.resolve('@scheme')).to eq 'https'
    end

    it 'resolves @request-target' do
      expect(resolver.resolve('@request-target')).to eq '/foo?param=Value&Pet=dog'
    end

    it 'resolves @path' do
      expect(resolver.resolve('@path')).to eq '/foo'
    end

    it 'resolves @query' do
      expect(resolver.resolve('@query')).to eq '?param=Value&Pet=dog'
    end

    it 'resolves @query-param with name parameter' do
      qp = HTTPMessageSignatures::RFC9421::ComponentIdentifier.new('@query-param', 'name' => 'Pet')
      expect(resolver.resolve(qp)).to eq 'dog'
    end

    it 'resolves @status for responses' do
      response_resolver = described_class.new(status: 200, headers: {})
      expect(response_resolver.resolve('@status')).to eq '200'
    end
  end

  describe '#resolve field components' do
    it 'resolves a header field' do
      expect(resolver.resolve('content-type')).to eq 'application/json'
    end

    it 'resolves header fields case-insensitively' do
      expect(resolver.resolve('Content-Type')).to eq 'application/json'
    end

    it 'strips whitespace from header values' do
      ws_resolver = described_class.new(headers: { 'X-Custom' => '  hello  world  ' })
      expect(ws_resolver.resolve('x-custom')).to eq 'hello world'
    end
  end

  describe 'error handling' do
    it 'raises for unknown derived components' do
      expect { resolver.resolve('@unknown') }
        .to raise_error HTTPMessageSignatures::ParseError, /Unknown derived component/
    end

    it 'raises for missing header fields' do
      expect { resolver.resolve('x-missing') }
        .to raise_error HTTPMessageSignatures::ParseError, /Header field not found/
    end

    it 'raises for @method without a request' do
      bare = described_class.new(headers: {})
      expect { bare.resolve('@method') }
        .to raise_error HTTPMessageSignatures::ParseError, /requires a request/
    end

    it 'raises for @status without a response' do
      expect { resolver.resolve('@status') }
        .to raise_error HTTPMessageSignatures::ParseError, /requires a response/
    end

    it 'raises for @query-param with missing parameter' do
      qp = HTTPMessageSignatures::RFC9421::ComponentIdentifier.new('@query-param', 'name' => 'missing')
      expect { resolver.resolve(qp) }
        .to raise_error HTTPMessageSignatures::ParseError, /Query parameter not found/
    end
  end

  describe 'edge cases' do
    it 'resolves @authority with non-default port' do
      r = described_class.new(url: 'https://example.com:8443/path')
      expect(r.resolve('@authority')).to eq 'example.com:8443'
    end

    it 'omits default port for https' do
      r = described_class.new(url: 'https://example.com:443/path')
      expect(r.resolve('@authority')).to eq 'example.com'
    end

    it 'omits default port for http' do
      r = described_class.new(url: 'http://example.com:80/path')
      expect(r.resolve('@authority')).to eq 'example.com'
    end

    it 'resolves @path as / for empty path' do
      r = described_class.new(url: 'https://example.com')
      expect(r.resolve('@path')).to eq '/'
    end

    it 'resolves @query as ? for absent query string' do
      r = described_class.new(url: 'https://example.com/path')
      expect(r.resolve('@query')).to eq '?'
    end
  end
end
