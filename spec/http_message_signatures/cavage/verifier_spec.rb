require 'openssl'

RSpec.describe HttpMessageSignatures::Cavage::Verifier do
  let(:rsa_key)    { OpenSSL::PKey::RSA.generate 2048 }
  let(:public_key) { rsa_key.public_key }
  let(:key_id)     { 'https://example.com/users/alice#main-key' }

  let :signer do
    HttpMessageSignatures::Cavage::Signer.new key_id: key_id, private_key: rsa_key
  end

  let(:verifier) { described_class.new }

  let :signed_headers do
    signer.sign(
      method:  'POST',
      path:    '/inbox',
      headers: {
        'Host'         => 'remote.example',
        'Date'         => Time.now.httpdate,
        'Content-Type' => 'application/activity+json'
      },
      body:    '{"type":"Create"}'
    )
  end

  describe '#verify' do
    it 'returns true for a valid signature' do
      result = verifier.verify(method:  'POST',
                               path:    '/inbox',
                               headers: signed_headers,
                               body:    '{"type":"Create"}') { |_key_id| public_key }

      expect(result).to be true
    end

    it 'returns false when the signature does not match' do
      # Tamper with the body
      result = verifier.verify(method:  'POST',
                               path:    '/inbox',
                               headers: signed_headers,
                               body:    '{"type":"Delete"}') { |_key_id| public_key }

      expect(result).to be false
    end

    it 'returns false when the wrong key is used' do
      wrong_key = OpenSSL::PKey::RSA.generate(2048).public_key

      result = verifier.verify(method:  'POST',
                               path:    '/inbox',
                               headers: signed_headers,
                               body:    '{"type":"Create"}') { |_key_id| wrong_key }

      expect(result).to be false
    end

    it 'yields the key_id to the block for key resolution' do
      yielded_key_id = nil

      verifier.verify(method:  'POST',
                      path:    '/inbox',
                      headers: signed_headers,
                      body:    '{"type":"Create"}') do |kid|
        yielded_key_id = kid
        public_key
      end

      expect(yielded_key_id).to eq key_id
    end

    it 'raises VerificationError when Signature header is missing' do
      expect do
        verifier.verify(method:  'POST',
                        path:    '/inbox',
                        headers: { 'Host' => 'example.com' },
                        body:    '') { |_key_id| public_key }
      end.to raise_error HttpMessageSignatures::VerificationError, /Signature header/i
    end

    it 'raises KeyError when the key resolver returns nil' do
      expect do
        verifier.verify(method:  'POST',
                        path:    '/inbox',
                        headers: signed_headers,
                        body:    '{"type":"Create"}') { |_key_id| nil }
      end.to raise_error HttpMessageSignatures::KeyError, /key_id/
    end

    it 'verifies a GET request without body' do
      get_headers = signer.sign method:  'GET',
                                path:    '/users/alice',
                                headers: { 'Host' => 'remote.example', 'Date' => Time.now.httpdate }

      result = verifier.verify(method:  'GET',
                               path:    '/users/alice',
                               headers: get_headers) { |_key_id| public_key }

      expect(result).to be true
    end

    it 'returns false when a header was tampered with' do
      tampered = signed_headers.dup
      tampered['Date'] = 'Mon, 10 Feb 2025 12:00:00 GMT'

      result = verifier.verify(method:  'POST',
                               path:    '/inbox',
                               headers: tampered,
                               body:    '{"type":"Create"}') { |_key_id| public_key }

      expect(result).to be false
    end
  end

  describe 'Date freshness' do
    it 'returns false when the Date header is too old (default 12h window)' do
      old_date = (Time.now - (13 * 3600)).httpdate

      old_headers = signer.sign method:  'POST',
                                path:    '/inbox',
                                headers: {
                                  'Host'         => 'remote.example',
                                  'Date'         => old_date,
                                  'Content-Type' => 'application/activity+json'
                                },
                                body:    '{"type":"Create"}'

      result = verifier.verify(method:  'POST',
                               path:    '/inbox',
                               headers: old_headers,
                               body:    '{"type":"Create"}') { |_key_id| public_key }

      expect(result).to be false
    end

    it 'returns true when the Date header is within the window' do
      recent_date = (Time.now - (11 * 3600)).httpdate
      recent_headers = signer.sign method:  'POST',
                                   path:    '/inbox',
                                   headers: {
                                     'Host'         => 'remote.example',
                                     'Date'         => recent_date,
                                     'Content-Type' => 'application/activity+json'
                                   },
                                   body:    '{"type":"Create"}'

      result = verifier.verify(method:  'POST',
                               path:    '/inbox',
                               headers: recent_headers,
                               body:    '{"type":"Create"}') { |_key_id| public_key }

      expect(result).to be true
    end

    it 'accepts a custom clock_skew window' do
      custom_verifier = described_class.new clock_skew: 300 # 5 minutes

      old_date = (Time.now - 600).httpdate # 10 minutes ago
      old_headers = signer.sign method:  'POST',
                                path:    '/inbox',
                                headers: {
                                  'Host'         => 'remote.example',
                                  'Date'         => old_date,
                                  'Content-Type' => 'application/activity+json'
                                },
                                body:    '{"type":"Create"}'

      result = custom_verifier.verify(method:  'POST',
                                      path:    '/inbox',
                                      headers: old_headers,
                                      body:    '{"type":"Create"}') { |_key_id| public_key }

      expect(result).to be false
    end

    it 'skips Date freshness check when clock_skew is nil' do
      lenient_verifier = described_class.new clock_skew: nil

      old_date = (Time.now - (48 * 3600)).httpdate # 2 days ago
      old_headers = signer.sign method:  'POST',
                                path:    '/inbox',
                                headers: {
                                  'Host'         => 'remote.example',
                                  'Date'         => old_date,
                                  'Content-Type' => 'application/activity+json'
                                },
                                body:    '{"type":"Create"}'

      result = lenient_verifier.verify(method:  'POST',
                                       path:    '/inbox',
                                       headers: old_headers,
                                       body:    '{"type":"Create"}') { |_key_id| public_key }

      expect(result).to be true
    end

    it 'skips Date freshness when Date header is not present' do
      # Sign with only (request-target) and host, no date
      no_date_headers = signer.sign method:         'GET',
                                    path:           '/users/alice',
                                    headers:        { 'Host' => 'remote.example' },
                                    signed_headers: %w[(request-target) host]

      result = verifier.verify(method:  'GET',
                               path:    '/users/alice',
                               headers: no_date_headers) { |_key_id| public_key }

      expect(result).to be true
    end
  end

  describe '#verify!' do
    it 'returns true for a valid signature' do
      result = verifier.verify!(method:  'POST',
                                path:    '/inbox',
                                headers: signed_headers,
                                body:    '{"type":"Create"}') { |_key_id| public_key }

      expect(result).to be true
    end

    it 'raises VerificationError for an invalid signature' do
      expect do
        verifier.verify!(method:  'POST',
                         path:    '/inbox',
                         headers: signed_headers,
                         body:    '{"type":"Delete"}') { |_key_id| public_key }
      end.to raise_error HttpMessageSignatures::VerificationError, /signature/i
    end
  end
end
