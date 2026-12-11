# SSTP

`sstp` endpoint is a Secure Socket Tunneling Protocol ([MS-SSTP](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-sstp/)) client.

It authenticates with MS-CHAPv2, CHAP-MD5 or PAP, as the server asks, and carries IPv4 only.

## Structure

```json
{
  "type": "sstp",
  "tag": "sstp",

  "server": "127.0.0.1",
  "server_port": 443,
  "username": "",
  "password": "",
  "tls": {},
  "system": false,
  "name": "",
  "mtu": 1400,
  "udp_timeout": "",
  "on_demand": false,

  ... // Dial Fields
}
```

## Fields

### server

==Required==

The server address.

### server_port

The server port.

`443` is used by default.

### username

PPP username.

### password

PPP password.

### tls

TLS configuration, see [TLS](/configuration/shared/tls/#outbound).

TLS is always enabled.

### system

Use system interface.

Requires privilege and cannot conflict with existing system interfaces.

If disabled, sing-box uses the internal network stack.

### name

Custom interface name for system interface.

An automatically generated `sstp` interface name is used by default.

### mtu

Tunnel MTU, also sent to the server as the PPP MRU.

`1400` will be used by default.

### udp_timeout

UDP NAT expiration time.

`5m` will be used by default.

### on_demand

Allow the endpoint to be disconnected when necessary.

## Dial Fields

See [Dial Fields](/configuration/shared/dial/) for details.
