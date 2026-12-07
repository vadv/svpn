//! Egress по маршруту назначения: `SO_BINDTODEVICE` не даёт потокам
//! заворачиваться обратно в TUN (/1 перекрывают default), а connected LAN
//! идёт через свой интерфейс, а не через default-route WAN.

use std::{cmp::Reverse, io, net::SocketAddr, time::Duration};

#[cfg(target_os = "linux")]
use anyhow::Context;
use anyhow::Result;
#[cfg(not(target_os = "linux"))]
use anyhow::bail;

#[derive(Clone, Debug)]
struct RouteEntry {
    destination: u32,
    mask: u32,
    metric: u32,
    device: String,
}

/// Маршруты IPv4 хоста: выбор интерфейса по самому специфичному префиксу.
#[derive(Clone, Debug)]
pub struct RouteTable {
    /// Интерфейс default-маршрута; его может не быть (у хоста без выхода наружу).
    default_device: Option<String>,
    entries: Vec<RouteEntry>,
}

impl RouteTable {
    /// Разбор `/proc/net/route`. Адреса и маски там little-endian hex.
    pub fn parse(text: &str, skip: &str) -> Option<Self> {
        let mut default: Option<(u32, String)> = None;
        let mut entries = Vec::new();
        for line in text.lines().skip(1) {
            let mut fields = line.split_whitespace();
            let (
                Some(device),
                Some(destination),
                Some(_gateway),
                Some(_flags),
                Some(_refcnt),
                Some(_use),
                Some(metric),
                Some(mask),
            ) = (
                fields.next(),
                fields.next(),
                fields.next(),
                fields.next(),
                fields.next(),
                fields.next(),
                fields.next(),
                fields.next(),
            )
            else {
                continue;
            };
            if device == skip || device == "lo" {
                continue;
            }
            let (Ok(destination), Ok(mask), Ok(metric)) = (
                u32::from_str_radix(destination, 16).map(u32::swap_bytes),
                u32::from_str_radix(mask, 16).map(u32::swap_bytes),
                u32::from_str_radix(metric, 16),
            ) else {
                continue;
            };
            if mask == 0
                && default
                    .as_ref()
                    .is_none_or(|(current, _)| metric < *current)
            {
                default = Some((metric, device.to_owned()));
            }
            entries.push(RouteEntry {
                destination: destination & mask,
                mask,
                metric,
                device: device.to_owned(),
            });
        }
        if default.is_none() && entries.is_empty() {
            return None;
        }
        Some(RouteTable {
            default_device: default.map(|(_, device)| device),
            entries,
        })
    }

    #[cfg(target_os = "linux")]
    pub fn load(tun: &str) -> Result<Self> {
        let text = std::fs::read_to_string("/proc/net/route").context("read /proc/net/route")?;
        RouteTable::parse(&text, tun).with_context(|| {
            format!("no IPv4 route outside {tun} in /proc/net/route — local egress unknown")
        })
    }

    #[cfg(not(target_os = "linux"))]
    pub fn load(_tun: &str) -> Result<Self> {
        bail!("local-proxy route detection requires Linux (/proc/net/route)")
    }

    pub fn default_device(&self) -> Option<&str> {
        self.default_device.as_deref()
    }

    /// Интерфейс для адреса: longest prefix, затем наименьшая метрика, а без
    /// совпавшего маршрута — default. `None`: адресу некуда уйти с этой машины.
    pub fn device_for(&self, ip: std::net::Ipv4Addr) -> Option<&str> {
        let ip = u32::from(ip);
        self.entries
            .iter()
            .filter(|entry| ip & entry.mask == entry.destination)
            .min_by_key(|entry| (Reverse(entry.mask.count_ones()), entry.metric))
            .map(|entry| entry.device.as_str())
            .or(self.default_device())
    }

    /// Устройства, которые могут понадобиться исходящим потокам.
    pub fn devices(&self) -> Vec<&str> {
        let mut devices: Vec<&str> = self.default_device().into_iter().collect();
        for entry in &self.entries {
            if !devices.contains(&entry.device.as_str()) {
                devices.push(&entry.device);
            }
        }
        devices
    }
}

/// Интерфейс default-маршрута с минимальной метрикой, кроме TUN и loopback.
#[cfg(target_os = "linux")]
pub fn parse_route_table(text: &str, skip: &str) -> Option<String> {
    RouteTable::parse(text, skip)?
        .default_device()
        .map(str::to_owned)
}

#[cfg(target_os = "linux")]
pub fn wan_device(tun: &str) -> Result<String> {
    RouteTable::load(tun)?
        .default_device
        .context("no default route outside the TUN")
}

#[cfg(not(target_os = "linux"))]
pub fn wan_device(_tun: &str) -> Result<String> {
    bail!("local-proxy WAN detection requires Linux (/proc/net/route)")
}

fn bound_socket(
    domain: socket2::Domain,
    kind: socket2::Type,
    protocol: Option<socket2::Protocol>,
    device: Option<&str>,
) -> io::Result<socket2::Socket> {
    let socket = socket2::Socket::new(domain, kind, protocol)?;
    // Привязка к устройству существует только на Linux; вне Linux (тесты на
    // host) device всегда None.
    #[cfg(target_os = "linux")]
    if let Some(device) = device {
        // Без CAP_NET_RAW привязка к устройству запрещена; svpn на роутере
        // и так работает с TUN от root.
        socket.bind_device(Some(device.as_bytes()))?;
    }
    #[cfg(not(target_os = "linux"))]
    let _ = device;
    Ok(socket)
}

/// Исходящий TCP: привязка к WAN, keep-alive, connect с дедлайном.
pub async fn tcp_connect(
    device: Option<&str>,
    target: SocketAddr,
    timeout: Duration,
) -> io::Result<tokio::net::TcpStream> {
    let socket = bound_socket(
        socket2::Domain::for_address(target),
        socket2::Type::STREAM,
        None,
        device,
    )?;
    socket.set_keepalive(true)?;
    socket.set_nonblocking(true)?;
    let stream: std::net::TcpStream = socket.into();
    let socket = tokio::net::TcpSocket::from_std_stream(stream);
    match tokio::time::timeout(timeout, socket.connect(target)).await {
        Ok(result) => result,
        Err(_) => Err(io::Error::new(
            io::ErrorKind::TimedOut,
            format!("connect {target} timed out"),
        )),
    }
}

/// Исходящий UDP: один unconnected-сокет на поток. Цель может ответить
/// с другого адреса (weak-host: основной адрес интерфейса), connected-сокет
/// такое ядро отбрасывает молча; демультиплексация — по локальному порту.
pub fn udp_socket(device: Option<&str>, target: SocketAddr) -> io::Result<tokio::net::UdpSocket> {
    let socket = bound_socket(
        socket2::Domain::for_address(target),
        socket2::Type::DGRAM,
        None,
        device,
    )?;
    socket.set_nonblocking(true)?;
    let std_socket: std::net::UdpSocket = socket.into();
    let socket = tokio::net::UdpSocket::from_std(std_socket)?;
    Ok(socket)
}

/// Исходящий ICMP echo: один RAW-сокет на прокси. Тип — `UdpSocket`:
/// send_to/recv_from работают и на raw, ядро строит IP-заголовок при
/// отправке, приём возвращает весь пакет. Ответ может прийти с любого
/// адреса хоста (weak-host), демультиплексация — по identifier, не по
/// адресу. Требует CAP_NET_RAW (на роутере есть — TUN и так от root).
pub fn icmp_socket(device: Option<&str>) -> io::Result<tokio::net::UdpSocket> {
    let socket = bound_socket(
        socket2::Domain::IPV4,
        socket2::Type::RAW,
        Some(socket2::Protocol::ICMPV4),
        device,
    )?;
    socket.set_nonblocking(true)?;
    let std_socket: std::net::UdpSocket = socket.into();
    let socket = tokio::net::UdpSocket::from_std(std_socket)?;
    Ok(socket)
}
