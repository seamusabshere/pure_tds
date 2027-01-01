# frozen_string_literal: true

module PureTds
  class Error < StandardError
    attr_accessor :source, :severity, :db_error_number, :os_error_number,
                  :state, :server_name, :proc_name, :line_number

    def initialize(message = nil)
      super
      @severity = nil
      @db_error_number = nil
      @os_error_number = nil
      @state = nil
      @server_name = nil
      @proc_name = nil
      @line_number = nil
    end
  end

  class ConnectionError < Error
  end

  class TimeoutError < Error
  end

  class ProtocolError < Error
  end
end
