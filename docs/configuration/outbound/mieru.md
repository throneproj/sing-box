---
icon: material/new-box
---

!!! quote "Changes in sing-box 1.15.0"

    :material-plus: [port_bindings](#port_bindings)  
    :material-plus: [handshake_mode](#handshake_mode)  
    :material-plus: [mtu](#mtu)

!!! question "Since sing-box 1.14.0"

### Structure

```json
{
  "type": "mieru",
  "tag": "mieru-out",

  "server": "127.0.0.1",
  "server_port": 2999,
  "server_ports": [
    "3000-3100"
  ],
  "port_bindings": [
    {
      "port": 2999,
      "transport": "TCP"
    },
    {
      "port_range": "3000-3100",
      "transport": "UDP"
    }
  ],
  "transport": "TCP",
  "username": "user",
  "password": "password",
  "multiplexing": "MULTIPLEXING_LOW",
  "handshake_mode": "HANDSHAKE_STANDARD",
  "mtu": 1400,
  "traffic_pattern": "",

  ... // Dial Fields
}
```

!!! info ""

    At least one of `server_port`, `server_ports` and `port_bindings` is required.

### Fields

#### server

==Required==

The server address.

#### server_port

The server port.

#### server_ports

Server port range list, such as `3000-3100`.

#### port_bindings

!!! question "Since sing-box 1.15.0"

Server port list, each with its own transport.

Each binding sets exactly one of `port` and `port_range`, the latter in the same format as `server_ports`.

An empty `transport` uses the outbound [transport](#transport).

#### transport

Transport of `server_port`, `server_ports` and port bindings without their own `transport`.

One of `TCP` `UDP`.

#### username

==Required==

Authentication username.

#### password

==Required==

Authentication password.

#### multiplexing

Multiplexing level.

One of `MULTIPLEXING_OFF` `MULTIPLEXING_LOW` `MULTIPLEXING_MIDDLE` `MULTIPLEXING_HIGH`. Higher levels reuse underlying connections more often.

`MULTIPLEXING_LOW` is used by default.

#### handshake_mode

!!! question "Since sing-box 1.15.0"

Handshake mode.

| Mode                 | Description                                                                    |
|----------------------|--------------------------------------------------------------------------------|
| `HANDSHAKE_STANDARD` | Wait for the server to connect to the destination before sending data (1-RTT). |
| `HANDSHAKE_NO_WAIT`  | Send the first data together with the handshake (0-RTT).                       |

`HANDSHAKE_STANDARD` is used by default.

#### mtu

!!! question "Since sing-box 1.15.0"

Maximum transmission unit, between `1280` and `1500`. Must match the server.

Only applies to the `UDP` transport.

`1400` is used by default.

#### traffic_pattern

Traffic pattern, the base64 encoded protobuf printed by `mieru export traffic-pattern`.

### Dial Fields

See [Dial Fields](/configuration/shared/dial/) for details.
