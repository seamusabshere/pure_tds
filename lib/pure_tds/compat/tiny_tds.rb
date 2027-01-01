# frozen_string_literal: true

require_relative '../../pure_tds'

# Opt-in load-path shim: run with -I<gem>/lib/pure_tds/compat so
# `require 'tiny_tds'` resolves directly to PureTds with TinyTds's 7.3 default.
PureTds::Client.default_tds_version = '7.3'

unless defined?(TinyTds)
  TinyTds = PureTds
  $LOADED_FEATURES << 'tiny_tds.rb' unless $LOADED_FEATURES.any? { |path| path.end_with?('/tiny_tds.rb') || path == 'tiny_tds.rb' }
end
