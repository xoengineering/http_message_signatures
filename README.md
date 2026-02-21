# HTTP Message Signatures

Sign and verify HTTP messages for the Fediverse.

Supports [draft-cavage-http-signatures](https://datatracker.ietf.org/doc/html/draft-cavage-http-signatures)
(the legacy standard used by Mastodon, Pleroma, PeerTube, etc.)
and [RFC 9421](https://www.rfc-editor.org/rfc/rfc9421.html)
(the final HTTP Message Signatures standard).

## Features

- Framework agnostic — Works with any Ruby framework or plain scripts
- Draft-Cavage     — Sign and verify using the legacy Fediverse standard
- RFC 9421         — Sign and verify using the final standard
- RSA-SHA256       — The algorithm used by the Fediverse today
- Ed25519          — Modern key support
- Interop          — Battle-tested workarounds for Pleroma, PeerTube, etc.

## Installation

Add this line to your application's Gemfile:

```ruby
gem 'http_message_signatures'
```

And then execute:

```sh
bundle install
```

Or install it yourself as:

```sh
gem install http_message_signatures
```

## Usage

*Coming soon — see TODO.md for implementation plan.*

## Development

```sh
bundle install
bundle exec rspec
bundle exec rubocop
bundle exec rake
```

## Contributing

Bug reports and pull requests are welcome on GitHub at
https://github.com/xoengineering/http_message_signatures.

## License

The gem is available as open source under the terms of the
[GNU Affero General Public License v3.0](https://www.gnu.org/licenses/agpl-3.0.html).

## References

- [HTTP Signatures (draft-cavage)](https://datatracker.ietf.org/doc/html/draft-cavage-http-signatures)
- [RFC 9421 — HTTP Message Signatures](https://www.rfc-editor.org/rfc/rfc9421.html)
- [ActivityPub](https://www.w3.org/TR/activitypub/)
