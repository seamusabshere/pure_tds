# frozen_string_literal: true

require 'json'
require 'socket'

module PureTds
  module TestSupport
    # Lightweight pure-Ruby Toxiproxy-compatible HTTP API and TCP proxy used by
    # tiny_tds's client_test.rb network-failure tests without an external binary.
    class MiniToxiproxy
      attr_reader :api_port

      def initialize(api_host: '127.0.0.1', api_port: 8474)
        @api_host = api_host
        @api_port = api_port
        @mutex = Mutex.new
        @proxies = {}
        @http_server = nil
        @http_thread = nil
        @stopped = false
      end

      def start
        @stopped = false
        @http_server = TCPServer.new(@api_host, @api_port)
        @http_thread = Thread.new do
          loop do
            socket = @http_server.accept
            Thread.new(socket) { |conn| serve_http(conn) }
          end
        rescue IOError, Errno::EBADF
          nil
        end
        self
      end

      def stop
        @stopped = true
        @mutex.synchronize do
          @proxies.each_value(&:stop)
          @proxies.clear
        end
        @http_server&.close unless @http_server.nil? || @http_server.closed?
        @http_thread&.join(2)
      end

      private

      def serve_http(socket)
        request_line = socket.gets("\r\n")
        return if request_line.nil?

        method, full_path, = request_line.strip.split(' ', 3)
        path = full_path.to_s.split('?', 2).first
        content_length = 0
        while (header_line = socket.gets("\r\n"))
          break if header_line == "\r\n" || header_line.empty?

          key, value = header_line.split(':', 2)
          content_length = value.to_i if key&.casecmp('content-length')&.zero?
        end
        body = content_length > 0 ? socket.read(content_length).to_s : ''

        status, response_body = handle_request(method, path, body)
        reason = { 200 => 'OK', 201 => 'Created', 204 => 'No Content', 404 => 'Not Found', 500 => 'Internal Server Error' }[status] || 'OK'
        socket.write("HTTP/1.1 #{status} #{reason}\r\nContent-Type: application/json\r\nContent-Length: #{response_body.bytesize}\r\nConnection: close\r\n\r\n#{response_body}")
      rescue IOError, SystemCallError
        nil
      ensure
        socket.close unless socket.closed?
      end

      def handle_request(method, path, body)
        case [method, path]
        when ['POST', '/populate']
          specs = JSON.parse(body)
          proxies = specs.map { |spec| upsert_proxy(spec).to_h }
          [201, JSON.generate({ proxies: proxies })]
        when ['GET', '/proxies']
          map = @mutex.synchronize { @proxies.transform_values(&:to_h) }
          [200, JSON.generate(map)]
        when ['POST', '/reset']
          @mutex.synchronize { @proxies.each_value(&:clear_toxics) }
          [204, '']
        else
          if (match = path.match(%r{\A/proxies/([^/]+)\z}))
            proxy = @mutex.synchronize { @proxies[match[1]] }
            if proxy.nil?
              [404, JSON.generate({ error: 'proxy not found' })]
            elsif method == 'GET'
              [200, JSON.generate(proxy.to_h)]
            elsif method == 'DELETE'
              @mutex.synchronize { @proxies.delete(match[1])&.stop }
              [204, '']
            else
              [404, JSON.generate({ error: "unhandled #{method} #{path}" })]
            end
          elsif (match = path.match(%r{\A/proxies/([^/]+)/toxics\z}))
            proxy = @mutex.synchronize { @proxies[match[1]] }
            if proxy.nil?
              [404, JSON.generate({ error: 'proxy not found' })]
            elsif method == 'GET'
              [200, JSON.generate(proxy.toxics)]
            elsif method == 'POST'
              toxic = proxy.add_toxic(JSON.parse(body))
              [200, JSON.generate(toxic)]
            else
              [404, JSON.generate({ error: "unhandled #{method} #{path}" })]
            end
          elsif (match = path.match(%r{\A/proxies/([^/]+)/toxics/([^/]+)\z}))
            proxy = @mutex.synchronize { @proxies[match[1]] }
            if proxy && method == 'DELETE'
              proxy.remove_toxic(match[2])
              [204, '']
            else
              [404, JSON.generate({ error: 'toxic not found' })]
            end
          else
            [404, JSON.generate({ error: "unhandled #{method} #{path}" })]
          end
        end
      rescue StandardError => error
        [500, JSON.generate({ error: error.message })]
      end

      def upsert_proxy(spec)
        name = spec.fetch('name')
        @mutex.synchronize do
          @proxies[name]&.stop
          proxy = Proxy.new(
            name: name,
            listen: spec.fetch('listen'),
            upstream: spec.fetch('upstream'),
          )
          proxy.start
          @proxies[name] = proxy
        end
      end

      class Proxy
        attr_reader :name

        def initialize(name:, listen:, upstream:)
          @name = name
          @listen = listen
          @upstream = upstream
          @listen_host, @listen_port = split_host_port(listen)
          @upstream_host, @upstream_port = split_host_port(upstream)
          @mutex = Mutex.new
          @toxics = {}
          @server = nil
          @accept_thread = nil
          @active_sockets = []
          @stopped = false
        end

        def start
          @server = TCPServer.new(@listen_host, @listen_port)
          @accept_thread = Thread.new do
            loop do
              client_socket = @server.accept
              Thread.new(client_socket) { |sock| forward(sock) }
            end
          rescue IOError, Errno::EBADF
            nil
          end
        end

        def stop
          @stopped = true
          @server&.close unless @server.nil? || @server.closed?
          @mutex.synchronize do
            @active_sockets.each { |sock| safe_close(sock) }
            @active_sockets.clear
          end
          @accept_thread&.join(1)
        end

        def to_h
          {
            name: @name,
            listen: @listen,
            upstream: @upstream,
            enabled: true,
            toxics: toxics,
          }
        end

        def toxics
          @mutex.synchronize { @toxics.values }
        end

        def add_toxic(payload)
          toxic_name = payload['name'] || "#{payload['type']}_#{payload['stream'] || 'downstream'}"
          toxic = {
            'name' => toxic_name,
            'type' => payload.fetch('type'),
            'stream' => payload['stream'] || 'downstream',
            'toxicity' => payload['toxicity'] || 1.0,
            'attributes' => payload['attributes'] || {},
          }
          @mutex.synchronize { @toxics[toxic_name] = toxic }
          toxic
        end

        def remove_toxic(toxic_name)
          @mutex.synchronize { @toxics.delete(toxic_name) }
        end

        def clear_toxics
          @mutex.synchronize { @toxics.clear }
        end

        private

        def split_host_port(endpoint)
          host, _, port = endpoint.rpartition(':')
          host = '127.0.0.1' if host.empty? || host == 'localhost'
          [host, port.to_i]
        end

        def active_toxic(type)
          @mutex.synchronize { @toxics.values.find { |toxic| toxic['type'] == type } }
        end

        def forward(client_socket)
          timeout_toxic = active_toxic('timeout')
          if timeout_toxic && timeout_toxic['attributes']['timeout'].to_i == 0
            # Hold open silently until client login_timeout fires.
            register_socket(client_socket)
            sleep 15 until @stopped || client_socket.closed?
            return
          end

          upstream_socket = TCPSocket.new(@upstream_host, @upstream_port)
          client_socket.setsockopt(Socket::IPPROTO_TCP, Socket::TCP_NODELAY, 1)
          upstream_socket.setsockopt(Socket::IPPROTO_TCP, Socket::TCP_NODELAY, 1)
          register_socket(client_socket)
          register_socket(upstream_socket)

          t1 = Thread.new { relay(client_socket, upstream_socket) }
          t2 = Thread.new { relay(upstream_socket, client_socket) }
          t1.join
          t2.join
        rescue IOError, SystemCallError
          nil
        ensure
          unregister_socket(client_socket)
          unregister_socket(upstream_socket)
          safe_close(client_socket)
          safe_close(upstream_socket)
        end

        def relay(source, destination)
          loop do
            timeout_toxic = active_toxic('timeout')
            slow_close_toxic = active_toxic('slow_close')
            wait_seconds =
              if timeout_toxic && timeout_toxic['attributes']['timeout'].to_i > 0
                timeout_toxic['attributes']['timeout'].to_i / 1000.0
              end

            ready = IO.select([source], nil, nil, wait_seconds)
            if ready.nil?
              # Timeout toxic elapsed while idle: drop the connection abruptly.
              if slow_close_toxic
                sleep(slow_close_toxic['attributes']['delay'].to_i / 1000.0)
              end
              safe_close(source)
              safe_close(destination)
              break
            end

            chunk = source.readpartial(16_384)
            destination.write(chunk)
          end
        rescue EOFError, IOError, SystemCallError
          slow_close_toxic = active_toxic('slow_close')
          sleep(slow_close_toxic['attributes']['delay'].to_i / 1000.0) if slow_close_toxic
          safe_close(destination)
        end

        def register_socket(sock)
          return unless sock

          @mutex.synchronize { @active_sockets << sock }
        end

        def unregister_socket(sock)
          return unless sock

          @mutex.synchronize { @active_sockets.delete(sock) }
        end

        def safe_close(sock)
          sock&.close unless sock.nil? || sock.closed?
        rescue IOError, SystemCallError
          nil
        end
      end
    end
  end
end
