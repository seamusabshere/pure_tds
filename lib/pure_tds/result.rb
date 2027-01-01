# frozen_string_literal: true

module PureTds
  # Represents the response stream of a SQL_BATCH execution, mirroring TinyTds::Result.
  class Result
    include Enumerable

    ALLOWED_QUERY_OPTIONS = %i[as symbolize_keys cache_rows timezone empty_sets first].freeze
    ALLOWED_AS_OPTIONS = %i[hash array].freeze
    ALLOWED_TIMEZONE_OPTIONS = %i[local utc].freeze

    attr_reader :affected_rows, :return_code

    def initialize(client, token_stream, default_options)
      @client = client
      @token_stream = token_stream
      @query_options = default_options
      @columns = nil
      @field_sets = []
      @first_metadata_fields = nil
      @fields = []
      @cached_rows = nil
      @affected_rows = 0
      @return_code = nil
      @finished = false
      @canceled = false
      @pending_token = nil
      @pending_error = nil
      @metadata_read = false
      @current_raw_fields = nil
      @current_symbolized_fields = nil
      @pending_columns_for_first_metadata = nil
    end

    def fields
      read_until_metadata_or_done unless @metadata_read
      return @fields if @finished

      if @field_sets.length >= 2
        @field_sets
      elsif @field_sets.length == 1
        @field_sets[0]
      elsif @columns && !@columns.empty?
        active_field_names
      else
        @fields
      end
    end

    def each(options = {}, &block)
      unless options.empty?
        validate_query_options!(options)
        @query_options = @query_options.merge(options)
      end
      merged = @query_options
      validate_query_options!(merged)

      if @cached_rows && @finished
        if block
          @cached_rows.each(&block)
        end
        return @cached_rows
      end

      return_array = (merged[:as] == :array)
      symbolize = merged[:symbolize_keys]
      cache_rows = merged[:cache_rows]
      first_only = merged[:first]
      timezone = merged[:timezone]
      empty_sets = merged[:empty_sets]
      client_encoding = @client.encoding

      included_field_sets = []
      included_row_sets = []
      first_seen_fields = @first_metadata_fields

      current_columns = @columns
      visible_indices = current_columns ? compute_visible_indices(current_columns) : nil
      has_hidden_columns = visible_indices && current_columns && visible_indices.length < current_columns.length
      current_fields =
        if current_columns
          if !symbolize && !has_hidden_columns && @fields.length == current_columns.length
            @fields
          else
            build_field_names(current_columns, visible_indices: visible_indices, symbolize: symbolize, client_encoding: client_encoding)
          end
        end
      current_rows = []
      current_row_count = 0
      first_seen_fields ||= current_fields if current_fields && !current_fields.empty?
      current_error = @pending_error
      @pending_error = nil
      canceled_early = false

      flush_current_set = lambda do
        if current_fields && !current_fields.empty?
          if current_row_count > 0 || empty_sets
            included_field_sets << current_fields
            included_row_sets << current_rows if cache_rows
          end
        end
        current_columns = nil
        current_fields = nil
        current_rows = []
        current_row_count = 0
      end

      begin
        @token_stream.packet_io.begin_deadline(@client.timeout) unless @finished

        loop do
          token = next_token
          break if token.nil?

          case token[0]
          when :colmetadata
            flush_current_set.call
            current_columns = token[1]
            @columns = current_columns
            if current_columns.empty?
              visible_indices = nil
              has_hidden_columns = false
              current_fields = nil
            else
              visible_indices = compute_visible_indices(current_columns)
              has_hidden_columns = visible_indices.length < current_columns.length
              current_fields = build_field_names(current_columns, visible_indices: visible_indices, symbolize: symbolize, client_encoding: client_encoding)
              first_seen_fields ||= current_fields
            end
            @metadata_read = true
            store_active_fields(current_fields)
          when :colinfo
            if current_columns && apply_colinfo!(current_columns, token[1])
              visible_indices = compute_visible_indices(current_columns)
              has_hidden_columns = visible_indices.length < current_columns.length
              current_fields = build_field_names(current_columns, visible_indices: visible_indices, symbolize: symbolize, client_encoding: client_encoding)
              first_seen_fields = current_fields if first_seen_fields == @fields || included_field_sets.empty?
              store_active_fields(current_fields)
            end
          when :row, :nbcrow
            if current_columns.nil?
              raise ProtocolError, 'Received ROW token before COLMETADATA'
            end

            row =
              if !return_array && !has_hidden_columns
                if token[0] == :row
                  @token_stream.read_row_into_hash(
                    current_columns,
                    current_fields,
                    timezone: timezone,
                    client_encoding: client_encoding,
                  )
                else
                  @token_stream.read_nbcrow_into_hash(
                    current_columns,
                    current_fields,
                    timezone: timezone,
                    client_encoding: client_encoding,
                  )
                end
              else
                values =
                  if token[0] == :row
                    @token_stream.read_row_values(
                      current_columns,
                      timezone: timezone,
                      client_encoding: client_encoding,
                    )
                  else
                    @token_stream.read_nbcrow_values(
                      current_columns,
                      timezone: timezone,
                      client_encoding: client_encoding,
                    )
                  end
                visible_values = has_hidden_columns ? visible_indices.map { |idx| values[idx] } : values
                format_row(visible_values, keys: current_fields, return_array: return_array)
              end
            current_rows << row if cache_rows
            current_row_count += 1
            yield row if block

            if first_only
              canceled_early = true
              break
            end
          when :return_status
            @return_code = token[1]
            @client.send(:update_return_code, token[1])
          when :return_value, :tabname, :order
            # Allowed in tabular result streams; consumed by TokenStream.
          when :envchange
            @client.send(:apply_envchange, token[1])
          when :info
            @client.send(:dispatch_message_handler, token[1])
          when :error
            info = token[1]
            error = build_server_error(info)
            if info[:severity].to_i <= 10
              @client.send(:dispatch_message_handler, info)
            else
              current_error = error if current_error.nil? || error.severity.to_i >= current_error.severity.to_i
            end
          when :done
            done_info = token[1]
            @affected_rows = done_info[:row_count] if done_info[:has_count?]
            unless done_info[:more?]
              finish_stream!
              break
            end
          else
            raise ProtocolError, "Unexpected token #{token[0].inspect} in tabular result stream"
          end
        end

        if canceled_early
          flush_current_set.call
          finalize_fields_and_rows(included_field_sets, included_row_sets, first_seen_fields, cache_rows)
          @canceled = true
          @client.send(:mark_canceled!)
          drain_pending_or_attention!
          return @cached_rows
        end
      rescue TimeoutError => timeout_error
        cancel_after_timeout!
        raise timeout_error
      rescue ConnectionError, ProtocolError => transport_error
        @client.send(:mark_dead!)
        finish_stream!
        raise transport_error
      ensure
        @token_stream&.packet_io&.clear_deadline
      end

      flush_current_set.call
      finalize_fields_and_rows(included_field_sets, included_row_sets, first_seen_fields, cache_rows)

      raise current_error if current_error

      @cached_rows
    end

    def do
      drain_without_abort! unless @finished
      @canceled = true
      @client.send(:mark_canceled!)
      @affected_rows
    end

    def insert
      drain_without_abort! unless @finished
      identity_result = @client.execute(@client.identity_sql)
      row = identity_result.each(as: :array, cache_rows: true).first
      @canceled = true
      @client.send(:mark_canceled!)
      row ? row[0] : nil
    end

    def cancel
      return true if @finished

      @canceled = true
      @client.send(:mark_canceled!)
      drain_pending_or_attention!
      true
    end

    def canceled?
      @canceled
    end

    private

    def finalize_fields_and_rows(included_field_sets, included_row_sets, first_seen_fields, cache_rows)
      @field_sets = included_field_sets
      @first_metadata_fields = first_seen_fields

      if included_field_sets.length >= 2
        @fields = included_field_sets
        @cached_rows = cache_rows ? included_row_sets : []
      elsif included_field_sets.length == 1
        @fields = included_field_sets[0]
        @cached_rows = cache_rows ? included_row_sets[0] : []
      elsif first_seen_fields && !first_seen_fields.empty?
        @fields = first_seen_fields
        @cached_rows = []
      else
        @fields = []
        @cached_rows = []
      end
    end

    def store_active_fields(field_names)
      @current_raw_fields = field_names
      @current_symbolized_fields = field_names
      @fields = field_names || []
    end

    def active_field_names
      @current_raw_fields || []
    end

    def compute_visible_indices(columns)
      indices = []
      columns.each_with_index do |column, index|
        indices << index unless column.hidden
      end
      indices
    end

    def apply_colinfo!(columns, colinfo_entries)
      changed = false
      colinfo_entries.each do |entry|
        index = entry[:col_num] - 1
        next if index < 0 || index >= columns.length
        if entry[:hidden] && !columns[index].hidden
          columns[index].hidden = true
          changed = true
        end
      end
      changed
    end

    def build_field_names(columns, visible_indices: nil, symbolize:, client_encoding:)
      selected =
        if visible_indices
          visible_indices.map { |index| columns[index] }
        else
          columns.reject(&:hidden)
        end
      if symbolize
        selected.map { |column| column.name.encode(client_encoding).to_sym }
      else
        selected.map { |column| column.name.encode(client_encoding).freeze }
      end
    end

    def read_until_metadata_or_done
      symbolize = @query_options[:symbolize_keys]
      client_encoding = @client.encoding
      @token_stream.packet_io.begin_deadline(@client.timeout)
      loop do
        token = next_token
        if token.nil?
          finish_stream!
          break
        end

        case token[0]
        when :colmetadata
          @columns = token[1]
          fields =
            if @columns.empty?
              []
            else
              build_field_names(@columns, symbolize: symbolize, client_encoding: client_encoding)
            end
          @first_metadata_fields ||= fields unless fields.empty?
          store_active_fields(fields)
          @metadata_read = true
          break
        when :colinfo
          if @columns && apply_colinfo!(@columns, token[1])
            fields = build_field_names(@columns, symbolize: symbolize, client_encoding: client_encoding)
            @first_metadata_fields = fields
            store_active_fields(fields)
          end
        when :done
          done_info = token[1]
          @affected_rows = done_info[:row_count] if done_info[:has_count?]
          unless done_info[:more?]
            finish_stream!
            @metadata_read = true
            break
          end
        when :return_status
          @return_code = token[1]
          @client.send(:update_return_code, token[1])
        when :envchange
          @client.send(:apply_envchange, token[1])
        when :info
          @client.send(:dispatch_message_handler, token[1])
        when :error
          info = token[1]
          if info[:severity].to_i <= 10
            @client.send(:dispatch_message_handler, info)
          else
            error = build_server_error(info)
            @pending_error = error if @pending_error.nil? || error.severity.to_i >= @pending_error.severity.to_i
          end
        when :row, :nbcrow
          raise ProtocolError, 'Received ROW token before COLMETADATA' if @columns.nil?

          @pending_token = token
          @metadata_read = true
          break
        when :tabname, :order, :return_value
          # Allowed in tabular result streams; consumed by TokenStream.
        else
          raise ProtocolError, "Unexpected token #{token[0].inspect} in tabular result stream"
        end
      end

      if @finished && @pending_error
        error = @pending_error
        @pending_error = nil
        raise error
      end
    rescue TimeoutError => timeout_error
      cancel_after_timeout!
      raise timeout_error
    rescue ConnectionError, ProtocolError => transport_error
      @client.send(:mark_dead!)
      finish_stream!
      raise transport_error
    ensure
      @token_stream&.packet_io&.clear_deadline
    end

    def drain_without_abort!
      packet_io = @token_stream.packet_io
      current_error = @pending_error
      @pending_error = nil
      packet_io.begin_deadline(@client.timeout)
      loop do
        token = next_token
        if token.nil?
          finish_stream!
          break
        end

        case token[0]
        when :colmetadata
          @columns = token[1]
          fields =
            if @columns.empty?
              []
            else
              build_field_names(@columns, symbolize: @query_options[:symbolize_keys], client_encoding: @client.encoding)
            end
          @first_metadata_fields ||= fields unless fields.empty?
          store_active_fields(fields)
          @metadata_read = true
        when :row
          raise ProtocolError, 'Received ROW token before COLMETADATA' if @columns.nil?

          @token_stream.skip_row_values(@columns)
        when :nbcrow
          raise ProtocolError, 'Received ROW token before COLMETADATA' if @columns.nil?

          @token_stream.skip_nbcrow_values(@columns)
        when :tabname, :colinfo, :order, :return_value
          # Allowed in tabular result streams; consumed by TokenStream.
        when :return_status
          @return_code = token[1]
          @client.send(:update_return_code, token[1])
        when :envchange
          @client.send(:apply_envchange, token[1])
        when :info
          @client.send(:dispatch_message_handler, token[1])
        when :error
          info = token[1]
          if info[:severity].to_i <= 10
            @client.send(:dispatch_message_handler, info)
          else
            error = build_server_error(info)
            current_error = error if current_error.nil? || error.severity.to_i >= current_error.severity.to_i
          end
        when :done
          done_info = token[1]
          @affected_rows = done_info[:row_count] if done_info[:has_count?]
          unless done_info[:more?]
            finish_stream!
            break
          end
        else
          raise ProtocolError, "Unexpected token #{token[0].inspect} in tabular result stream"
        end
      end
      raise current_error if current_error
    rescue TimeoutError => timeout_error
      cancel_after_timeout!
      raise timeout_error
    rescue ConnectionError, ProtocolError => transport_error
      @client.send(:mark_dead!)
      finish_stream!
      raise transport_error
    ensure
      packet_io.clear_deadline
    end

    def drain_pending_or_attention!
      packet_io = @token_stream.packet_io
      if packet_io.closed?
        finish_stream!
        return
      end

      if packet_io.stream_eom?
        finish_stream!
        if @pending_error
          error = @pending_error
          @pending_error = nil
          raise error
        end
        return
      end

      packet_io.send_attention
      drain_until_attention_done(packet_io)
      finish_stream!
      @pending_error = nil
    rescue TimeoutError, ConnectionError, ProtocolError
      @client.send(:mark_dead!)
      finish_stream!
    end

    def cancel_after_timeout!
      @canceled = true
      @client.send(:mark_canceled!)
      packet_io = @token_stream.packet_io
      return finish_stream! if packet_io.closed?

      packet_io.send_attention
      drain_until_attention_done(packet_io)
      finish_stream!
    rescue TimeoutError, ConnectionError, ProtocolError
      @client.send(:mark_dead!)
      finish_stream!
    end

    # When ATTENTION is sent mid-batch, SQL Server may already have emitted the
    # batch's normal final DONE packet on the wire before processing ATTENTION.
    # Drain tokens until we see a DONE packet with DONE_ATTN (0x0020) set so the
    # next batch never reads a stale DONE token.
    def drain_until_attention_done(packet_io)
      packet_io.begin_deadline([@client.timeout || 5, 5].max)
      loop do
        if @pending_token
          token = @pending_token
          @pending_token = nil
        elsif packet_io.stream_eom?
          break
        else
          token = @token_stream.read_token
        end
        case token[0]
        when :colmetadata
          @columns = token[1]
          fields =
            if @columns.empty?
              []
            else
              build_field_names(@columns, symbolize: @query_options[:symbolize_keys], client_encoding: @client.encoding)
            end
          @first_metadata_fields ||= fields unless fields.empty?
          store_active_fields(fields)
          @metadata_read = true
        when :row
          raise ProtocolError, 'Received ROW token before COLMETADATA' if @columns.nil?

          @token_stream.skip_row_values(@columns)
        when :nbcrow
          raise ProtocolError, 'Received ROW token before COLMETADATA' if @columns.nil?

          @token_stream.skip_nbcrow_values(@columns)
        when :tabname, :colinfo, :order, :return_value
          # Allowed in tabular result streams; consumed by TokenStream.
        when :return_status
          @return_code = token[1]
          @client.send(:update_return_code, token[1])
        when :envchange
          @client.send(:apply_envchange, token[1])
        when :info
          @client.send(:dispatch_message_handler, token[1])
        when :error
          info = token[1]
          if info[:severity].to_i <= 10
            @client.send(:dispatch_message_handler, info)
          else
            error = build_server_error(info)
            @pending_error = error if @pending_error.nil? || error.severity.to_i >= @pending_error.severity.to_i
          end
        when :done
          done_info = token[1]
          @affected_rows = done_info[:row_count] if done_info[:has_count?]
          if done_info[:attention?]
            break
          elsif !done_info[:more?]
            # Normal final DONE raced with ATTENTION; reset stream to drain the
            # server's subsequent DONE_ATTN acknowledgement packet.
            packet_io.reset_stream
          end
        else
          raise ProtocolError, "Unexpected token #{token[0].inspect} in tabular result stream"
        end
      end
    ensure
      packet_io.clear_deadline
    end

    def next_token
      return nil if @finished

      if @pending_token
        token = @pending_token
        @pending_token = nil
        return token
      end

      return nil if @token_stream.nil? || @token_stream.packet_io.stream_eom?

      @token_stream.read_token
    end

    def try_finish_trailing_tokens!
      return true if @finished

      packet_io = @token_stream.packet_io
      packet_io.begin_deadline(@client.timeout)
      loop do
        token = next_token
        if token.nil?
          finish_stream!
          return true
        end

        case token[0]
        when :row, :nbcrow, :colmetadata
          @pending_token = token
          return false
        when :tabname, :colinfo, :order, :return_value
          # Allowed non-row metadata/procedure tokens in tabular result stream.
        when :error
          info = token[1]
          if info[:severity].to_i <= 10
            @client.send(:dispatch_message_handler, info)
          else
            @pending_token = token
            return false
          end
        when :info
          @client.send(:dispatch_message_handler, token[1])
        when :return_status
          @return_code = token[1]
          @client.send(:update_return_code, token[1])
        when :envchange
          @client.send(:apply_envchange, token[1])
        when :done
          done_info = token[1]
          @affected_rows = done_info[:row_count] if done_info[:has_count?]
          unless done_info[:more?]
            finish_stream!
            return true
          end
        else
          raise ProtocolError, "Unexpected token #{token[0].inspect} in tabular result stream"
        end
      end
    rescue TimeoutError => timeout_error
      cancel_after_timeout!
      raise timeout_error
    rescue ConnectionError, ProtocolError => transport_error
      @client.send(:mark_dead!)
      finish_stream!
      raise transport_error
    ensure
      packet_io&.clear_deadline
    end

    def validate_query_options!(options)
      options.each_key do |key|
        unless ALLOWED_QUERY_OPTIONS.include?(key)
          raise ArgumentError, "unknown query option #{key.inspect} (expected one of #{ALLOWED_QUERY_OPTIONS.inspect})"
        end
      end
      if options.key?(:as) && !ALLOWED_AS_OPTIONS.include?(options[:as])
        raise ArgumentError, "invalid :as option #{options[:as].inspect} (expected #{ALLOWED_AS_OPTIONS.inspect})"
      end
      if options.key?(:timezone) && !ALLOWED_TIMEZONE_OPTIONS.include?(options[:timezone])
        raise ArgumentError, "invalid :timezone option #{options[:timezone].inspect} (expected #{ALLOWED_TIMEZONE_OPTIONS.inspect})"
      end
    end

    def finish_stream!
      @finished = true
      @metadata_read = true
      @client.send(:clear_sqlsent!)
    end

    def format_row(values, keys:, return_array:)
      return values if return_array

      row = {}
      keys.each_with_index do |key, index|
        row[key] = values[index]
      end
      row
    end

    def build_server_error(info)
      @client.send(:build_message_error, info)
    end
  end
end
