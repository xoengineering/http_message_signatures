RSpec.describe HttpMessageSignatures::Cavage::SigningString do
  describe '.build' do
    let :headers do
      {
        'Host'         => 'example.com',
        'Date'         => 'Sun, 09 Feb 2025 07:30:00 GMT',
        'Digest'       => 'SHA-256=abc123==',
        'Content-Type' => 'application/activity+json'
      }
    end

    it 'builds a signing string with (request-target)' do
      result = described_class.build method:         'post',
                                     path:           '/inbox',
                                     signed_headers: ['(request-target)', 'host', 'date'],
                                     headers:        headers

      expect(result).to eq <<~RESULT.chomp
        (request-target): post /inbox
        host: example.com
        date: Sun, 09 Feb 2025 07:30:00 GMT
      RESULT
    end

    it 'builds a signing string for a typical Mastodon POST' do
      result = described_class.build method:         'post',
                                     path:           '/users/bob/inbox',
                                     signed_headers: %w[(request-target) host date digest content-type],
                                     headers:        headers

      lines = result.split "\n"
      expect(lines.length).to eq 5
      expect(lines[0]).to eq '(request-target): post /users/bob/inbox'
      expect(lines[1]).to eq 'host: example.com'
      expect(lines[2]).to eq 'date: Sun, 09 Feb 2025 07:30:00 GMT'
      expect(lines[3]).to eq 'digest: SHA-256=abc123=='
      expect(lines[4]).to eq 'content-type: application/activity+json'
    end

    it 'lowercases header names in the signing string' do
      result = described_class.build method:         'get',
                                     path:           '/',
                                     signed_headers: ['Host'],
                                     headers:        headers

      expect(result).to eq 'host: example.com'
    end

    it 'looks up headers case-insensitively' do
      result = described_class.build method:         'get',
                                     path:           '/',
                                     signed_headers: ['HOST'],
                                     headers:        { 'host' => 'example.com' }

      expect(result).to eq 'host: example.com'
    end

    it 'builds a signing string for just date (default)' do
      result = described_class.build method:         'get',
                                     path:           '/',
                                     signed_headers: ['date'],
                                     headers:        headers

      expect(result).to eq 'date: Sun, 09 Feb 2025 07:30:00 GMT'
    end

    it 'lowercases the method in (request-target)' do
      result = described_class.build method:         'POST',
                                     path:           '/inbox',
                                     signed_headers: ['(request-target)'],
                                     headers:        {}

      expect(result).to eq '(request-target): post /inbox'
    end

    it 'raises SigningError when a required header is missing' do
      expect do
        described_class.build method:         'post',
                              path:           '/inbox',
                              signed_headers: %w[(request-target) host date digest],
                              headers:        { 'Host' => 'example.com', 'Date' => 'now' }
      end.to raise_error HttpMessageSignatures::SigningError, /digest/i
    end
  end
end
