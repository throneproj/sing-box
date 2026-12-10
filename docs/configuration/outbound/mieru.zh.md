---
icon: material/new-box
---

!!! quote "sing-box 1.15.0 中的更改"

    :material-plus: [port_bindings](#port_bindings)  
    :material-plus: [handshake_mode](#handshake_mode)  
    :material-plus: [mtu](#mtu)

!!! question "自 sing-box 1.14.0 起"

### 结构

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

  ... // 拨号字段
}
```

!!! info ""

    `server_port`、`server_ports` 与 `port_bindings` 至少需要设置其一。

### 字段

#### server

==必填==

服务器地址。

#### server_port

服务器端口。

#### server_ports

服务器端口范围列表，例如 `3000-3100`。

#### port_bindings

!!! question "自 sing-box 1.15.0 起"

服务器端口列表，每项使用各自的传输协议。

每项须设置 `port` 与 `port_range` 中的一个，且只能设置一个，后者格式与 `server_ports` 相同。

`transport` 为空时使用出站的 [transport](#transport)。

#### transport

`server_port`、`server_ports` 以及未设置 `transport` 的端口绑定所使用的传输协议。

`TCP` 或 `UDP`。

#### username

==必填==

认证用户名。

#### password

==必填==

认证密码。

#### multiplexing

多路复用级别。

`MULTIPLEXING_OFF` `MULTIPLEXING_LOW` `MULTIPLEXING_MIDDLE` `MULTIPLEXING_HIGH` 之一。级别越高，底层连接的复用越频繁。

默认使用 `MULTIPLEXING_LOW`。

#### handshake_mode

!!! question "自 sing-box 1.15.0 起"

握手模式。

| 模式                   | 描述                      |
|----------------------|-------------------------|
| `HANDSHAKE_STANDARD` | 等待服务器连接到目标后再发送数据（1-RTT）。 |
| `HANDSHAKE_NO_WAIT`  | 首个数据随握手一同发送（0-RTT）。     |

默认使用 `HANDSHAKE_STANDARD`。

#### mtu

!!! question "自 sing-box 1.15.0 起"

最大传输单元，范围为 `1280` 至 `1500`，必须与服务器一致。

仅适用于 `UDP` 传输。

默认使用 `1400`。

#### traffic_pattern

流量模式，即 `mieru export traffic-pattern` 输出的 base64 编码 protobuf。

### 拨号字段

拨号字段参阅 [拨号字段](/zh/configuration/shared/dial/)。
