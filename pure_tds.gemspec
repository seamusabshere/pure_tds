# frozen_string_literal: true

require_relative 'lib/pure_tds/version'

Gem::Specification.new do |spec|
  spec.name = 'pure_tds'
  spec.version = PureTds::VERSION
  spec.authors = ['Seamus Abshere']
  spec.email = ['seamus@abshere.net']

  spec.summary = 'Pure-Ruby TDS 7.3/7.4/8.0 client for Microsoft SQL Server and Azure SQL'
  spec.description =
    'A zero-C, zero-FreeTDS pure-Ruby implementation of the Microsoft Tabular ' \
    'Data Stream (MS-TDS) 7.3, 7.4, and 8.0 protocol, with strict allowlist ' \
    'parsing, TLS-in-Prelogin, TDS 8.0 strict TLS, Azure SQL routing and ' \
    'FEDAUTH token login, bounded streaming decoding, ATTENTION cancellation, ' \
    'a Sequel adapter, and an optional TinyTds drop-in shim.'
  spec.homepage = 'https://github.com/seamusabshere/pure_tds'
  spec.license = 'MIT'
  spec.required_ruby_version = '>= 3.1'

  spec.metadata = {
    'source_code_uri' => spec.homepage,
    'changelog_uri' => "#{spec.homepage}/blob/main/CHANGELOG.md",
    'bug_tracker_uri' => "#{spec.homepage}/issues",
    'rubygems_mfa_required' => 'true',
  }

  spec.files = Dir[
    'lib/**/*.rb',
    'LICENSE',
    'README.md',
    'CHANGELOG.md',
  ]
  spec.require_paths = ['lib']

  spec.add_dependency 'bigdecimal', '>= 2.0', '< 5'

  spec.add_development_dependency 'minitest', '>= 5.0', '< 7'
  spec.add_development_dependency 'rake', '~> 13.0'
  spec.add_development_dependency 'sequel', '~> 5.0'
end
