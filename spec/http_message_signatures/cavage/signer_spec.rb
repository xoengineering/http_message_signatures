require 'openssl'

RSpec.describe HTTPMessageSignatures::Cavage::Signer do
  let(:rsa_key) { OpenSSL::PKey::RSA.generate 2048 }
  let(:key_id)  { 'https://example.com/users/alice#main-key' }

  let :signer do
    described_class.new key_id: key_id, private_key: rsa_key
  end

  describe '#sign' do
    let :headers do
      {
        'Host'         => 'remote.example',
        'Date'         => 'Sun, 09 Feb 2025 07:30:00 GMT',
        'Content-Type' => 'application/activity+json'
      }
    end

    it 'returns headers with a Signature header added' do
      result = signer.sign method:  'POST',
                           path:    '/inbox',
                           headers: headers,
                           body:    '{"type":"Create"}'

      expect(result).to have_key 'Signature'
      expect(result).to have_key 'Date'
      expect(result).to have_key 'Host'
    end

    it 'generates a valid Signature header that can be parsed' do
      result = signer.sign method:  'POST',
                           path:    '/inbox',
                           headers: headers,
                           body:    '{"type":"Create"}'

      sig = HTTPMessageSignatures::Cavage::SignatureHeader.parse result['Signature']

      expect(sig.key_id).to        eq key_id
      expect(sig.algorithm).to     eq 'rsa-sha256'
      expect(sig.headers).to       include '(request-target)'
      expect(sig.signature).not_to be_empty
    end

    it 'adds a Digest header for the body' do
      body = '{"type":"Create"}'
      result = signer.sign method:  'POST',
                           path:    '/inbox',
                           headers: headers,
                           body:    body

      expected_digest = "SHA-256=#{Base64.strict_encode64(OpenSSL::Digest::SHA256.digest(body))}"

      expect(result['Digest']).to eq expected_digest
    end

    it 'does not add Digest header when body is nil' do
      result = signer.sign method:  'GET',
                           path:    '/users/alice',
                           headers: { 'Host' => 'remote.example', 'Date' => 'Sun, 09 Feb 2025 07:30:00 GMT' }

      expect(result).not_to have_key 'Digest'
    end

    it 'does not add Digest header when body is empty' do
      result = signer.sign method:  'GET',
                           path:    '/users/alice',
                           headers: { 'Host' => 'remote.example', 'Date' => 'Sun, 09 Feb 2025 07:30:00 GMT' },
                           body:    ''

      expect(result).not_to have_key 'Digest'
    end

    it 'produces a signature that can be verified with the public key' do
      body = '{"type":"Create"}'

      result = signer.sign method:  'POST',
                           path:    '/inbox',
                           headers: headers,
                           body:    body

      sig = HTTPMessageSignatures::Cavage::SignatureHeader.parse result['Signature']

      signing_string = HTTPMessageSignatures::Cavage::SigningString
                       .build method:         'POST',
                              path:           '/inbox',
                              signed_headers: sig.headers,
                              headers:        result

      decoded_sig = Base64.strict_decode64 sig.signature
      public_key  = rsa_key.public_key

      expect(public_key.verify('SHA256', decoded_sig, signing_string)).to be true
    end

    it 'uses custom signed_headers when provided' do
      result = signer.sign method:         'POST',
                           path:           '/inbox',
                           headers:        headers,
                           body:           '{"type":"Create"}',
                           signed_headers: %w[(request-target) host date]

      sig = HTTPMessageSignatures::Cavage::SignatureHeader.parse result['Signature']

      expect(sig.headers).to eq %w[(request-target) host date]
    end

    it 'defaults signed_headers to standard Fediverse set for POST' do
      result = signer.sign method:  'POST',
                           path:    '/inbox',
                           headers: headers,
                           body:    '{"type":"Create"}'

      sig = HTTPMessageSignatures::Cavage::SignatureHeader.parse result['Signature']

      expect(sig.headers).to eq %w[(request-target) host date digest content-type]
    end

    it 'defaults signed_headers to minimal set for GET' do
      result = signer.sign method:  'GET',
                           path:    '/users/alice',
                           headers: { 'Host' => 'remote.example', 'Date' => 'Sun, 09 Feb 2025 07:30:00 GMT' }

      sig = HTTPMessageSignatures::Cavage::SignatureHeader.parse result['Signature']

      expect(sig.headers).to eq %w[(request-target) host date]
    end

    it 'adds a Date header if missing' do
      result = signer.sign method:  'GET',
                           path:    '/users/alice',
                           headers: { 'Host' => 'remote.example' }

      expect(result['Date']).not_to be_nil
    end
  end
end
