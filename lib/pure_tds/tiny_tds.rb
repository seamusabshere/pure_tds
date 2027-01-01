# frozen_string_literal: true

require_relative '../pure_tds'

# Optional drop-in TinyTds compatibility shim.
# Require 'pure_tds/tiny_tds' before loading Sequel's :tinytds adapter
# (or ActiveRecord's SQL Server adapter) to run on pure Ruby without FreeTDS.
unless defined?(TinyTds)
  TinyTds = PureTds
  $LOADED_FEATURES << 'tiny_tds.rb' unless $LOADED_FEATURES.any? { |path| path.end_with?('/tiny_tds.rb') || path == 'tiny_tds.rb' }
end
