use hbb_common::ResultType;
use rn_seal::{Keys, OsRng, Ring, KEY_LEN};
use std::collections::{HashMap, HashSet, VecDeque};
use std::net::SocketAddr;
use std::time::{Duration, Instant};

/// 会话空闲上限（按服务端单调时钟计算）。超过后丢弃，避免旧地址被新使用者继承。
pub const SESSION_TTL: Duration = Duration::from_secs(600);
/// 活跃心跳保护期：设备近 15 秒刚有心跳时，仍拒绝时间倒退的 `RegisterPk`，防止在线设备被旧包干扰。
pub const REBOOT_RESET_GRACE: Duration = Duration::from_secs(15);
/// 首包与 `RegisterPk` 临时公钥去重表的固定上限。
const EPHEMERAL_REPLAY_CAP: usize = 65_536;

/// 推送发出口的处理结果。
pub enum Seal {
    /// 该地址没有信封会话，按明文发送。
    Plaintext,
    /// 会话尚未被对端确认，本次推送丢弃。
    Pending,
    /// 已封装的推送数据报。
    Datagram(Vec<u8>),
}

pub struct Slot {
    peer_id: String,
    ring: Ring,
    last_ts: u64,
    last_active: Instant,
}

/// 已建立的推送会话，按地址与节点 id 双向索引。
#[derive(Default)]
pub struct Sessions {
    by_addr: HashMap<SocketAddr, Slot>,
    by_peer: HashMap<String, SocketAddr>,
    /// 记录无旧会话或 `RegisterPk` 的 32 字节 Noise NK 临时公钥，阻止进程内重放。
    /// 稳态 `RegisterPeer` 心跳只走 `slot.last_ts` 单调检查，不写入此表。
    seen_ephemerals: HashSet<[u8; KEY_LEN]>,
    seen_order: VecDeque<[u8; KEY_LEN]>,
}

impl Sessions {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn install(
        &mut self,
        peer_id: String,
        addr: SocketAddr,
        seq: u32,
        ts: u64,
        keys: Keys,
        now: Instant,
    ) {
        if let Some(old) = self.by_peer.get(&peer_id).copied() {
            if old != addr {
                self.by_addr.remove(&old);
            }
        }
        if let Some(previous) = self.by_addr.get(&addr) {
            if previous.peer_id != peer_id {
                self.by_peer.remove(&previous.peer_id);
            }
        }
        let slot = self.by_addr.entry(addr).or_insert(Slot {
            peer_id: peer_id.clone(),
            ring: Ring::new(),
            last_ts: ts,
            last_active: now,
        });
        slot.ring.push(seq, keys);
        slot.last_ts = ts;
        slot.last_active = now;
        self.by_peer.insert(peer_id, addr);
    }

    /// 按确认标签把对应会话升为当前。
    pub fn confirm(&mut self, addr: SocketAddr, ack: &[u8; 8]) -> bool {
        match self.by_addr.get_mut(&addr) {
            Some(slot) => slot.ring.confirm(ack),
            None => false,
        }
    }

    /// 丢弃该地址的信封会话。明文注册走到同一地址时调用。
    pub fn remove_addr(&mut self, addr: SocketAddr) {
        if let Some(slot) = self.by_addr.remove(&addr) {
            if self.by_peer.get(&slot.peer_id) == Some(&addr) {
                self.by_peer.remove(&slot.peer_id);
            }
        }
    }

    /// 丢弃空闲过久的会话。
    pub fn expire(&mut self, now: Instant) {
        self.by_addr
            .retain(|_, slot| now.saturating_duration_since(slot.last_active) <= SESSION_TTL);
        self.by_peer
            .retain(|_, addr| self.by_addr.contains_key(addr));
    }

    /// 防重放校验：稳态心跳按会话内单调时间戳判定，不再强制卡死 ±120 秒墙钟窗口；
    /// 首包与 `RegisterPk` 靠 Noise NK 临时公钥去重，允许无电池 RTC 设备在开机时钟落后时直接注册。
    pub fn accept_request(
        &mut self,
        peer_id: &str,
        ephemeral: [u8; KEY_LEN],
        ts: u64,
        is_register_pk: bool,
        now: Instant,
    ) -> bool {
        if is_register_pk {
            if let Some(addr) = self.by_peer.get(peer_id).copied() {
                if let Some(slot) = self.by_addr.get(&addr) {
                    if now.saturating_duration_since(slot.last_active) < REBOOT_RESET_GRACE
                        && ts <= slot.last_ts
                    {
                        return false;
                    }
                }
            }
            // 不在验签前改写 `slot.last_ts`，避免非法 `RegisterPk` 污染在线设备的单调水位；
            // 合法注册在 `install()` 时统一刷新 `last_ts` 与 `last_active`。
            return self.remember_ephemeral(ephemeral);
        }

        if let Some(addr) = self.by_peer.get(peer_id).copied() {
            if let Some(slot) = self.by_addr.get_mut(&addr) {
                if ts <= slot.last_ts {
                    return false;
                }
                slot.last_ts = ts;
                slot.last_active = now;
                return true;
            }
        }
        self.remember_ephemeral(ephemeral)
    }

    fn remember_ephemeral(&mut self, ephemeral: [u8; KEY_LEN]) -> bool {
        if !self.seen_ephemerals.insert(ephemeral) {
            return false;
        }
        if self.seen_order.len() >= EPHEMERAL_REPLAY_CAP {
            if let Some(oldest) = self.seen_order.pop_front() {
                self.seen_ephemerals.remove(&oldest);
            }
        }
        self.seen_order.push_back(ephemeral);
        true
    }

    /// 用已确认的会话封装一条推送。
    ///
    /// 没有会话时返回 `Plaintext`，调用方退回明文路径；
    /// 会话还没被对端确认时返回 `Pending`，本次推送直接丢弃。
    pub fn seal(&mut self, addr: SocketAddr, inner: &[u8]) -> ResultType<Seal> {
        let slot = match self.by_addr.get_mut(&addr) {
            Some(slot) => slot,
            None => return Ok(Seal::Plaintext),
        };
        let entry = match slot.ring.current_mut() {
            Some(entry) => entry,
            None => return Ok(Seal::Pending),
        };
        let mut rng = OsRng;
        Ok(Seal::Datagram(entry.writer.seal(inner, &mut rng)?))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rn_seal::{Client, DeviceKey, Frame, OsRng, ServerHandshake};

    const PEER: &str = "rb-00112233445566778899aabbccddeeff";

    fn pair(seed: u8) -> (Keys, Keys) {
        let device = DeviceKey::from_secret_bytes([seed; 32]);
        let (request, client) = Client::start(&device.public_bytes(), b"inner").expect("start");
        let (_, stage) = ServerHandshake::read(&device, &request).expect("read");
        let (reply, server) = stage.respond(b"inner").expect("respond");
        let (_, client) = client.finish(&reply).expect("finish");
        (server, client)
    }

    fn inner_frame() -> Vec<u8> {
        Frame::new(0, 1, b"push".to_vec())
            .encode(&mut OsRng, rn_seal::plaintext_cap(false))
            .expect("encode")
    }

    #[test]
    fn push_waits_for_confirmation() {
        let addr: SocketAddr = "10.0.0.7:5000".parse().unwrap();
        let (server, client) = pair(9);
        let ack = client.ack;
        let inner = inner_frame();
        let mut sessions = Sessions::new();
        sessions.install(PEER.to_owned(), addr, 1, 1_000, server, Instant::now());
        // 对端确认之前没有解密状态，推送必须等待。
        assert!(matches!(
            sessions.seal(addr, &inner).unwrap(),
            Seal::Pending
        ));
        assert!(sessions.confirm(addr, &ack));
        let datagram = match sessions.seal(addr, &inner).unwrap() {
            Seal::Datagram(datagram) => datagram,
            _ => panic!("确认后必须走信封"),
        };
        let mut reader = client.into_reader();
        assert_eq!(reader.open(&datagram).expect("open"), inner);
    }

    #[test]
    fn unknown_addr_uses_plaintext() {
        let addr: SocketAddr = "10.0.0.8:5000".parse().unwrap();
        let mut sessions = Sessions::new();
        assert!(matches!(
            sessions.seal(addr, &inner_frame()).unwrap(),
            Seal::Plaintext
        ));
    }

    #[test]
    fn expire_and_remove_drop_session() {
        let addr: SocketAddr = "10.0.0.9:5000".parse().unwrap();
        let t0 = Instant::now();
        let (server, client) = pair(5);
        let mut sessions = Sessions::new();
        // 客户端墙钟停在 1970 年（ts=1_000）时，会话仍按服务端单调时钟保留完整 TTL。
        sessions.install(PEER.to_owned(), addr, 1, 1_000, server, t0);
        assert!(sessions.confirm(addr, &client.ack));
        sessions.expire(t0 + SESSION_TTL);
        assert!(matches!(
            sessions.seal(addr, &inner_frame()).unwrap(),
            Seal::Datagram(_)
        ));
        sessions.expire(t0 + SESSION_TTL + Duration::from_millis(1));
        assert!(matches!(
            sessions.seal(addr, &inner_frame()).unwrap(),
            Seal::Plaintext
        ));

        let (server, client) = pair(6);
        sessions.install(PEER.to_owned(), addr, 2, 2_000, server, t0);
        assert!(sessions.confirm(addr, &client.ack));
        sessions.remove_addr(addr);
        assert!(matches!(
            sessions.seal(addr, &inner_frame()).unwrap(),
            Seal::Plaintext
        ));
    }

    #[test]
    fn accepts_skewed_boot_clock_and_blocks_replays() {
        let addr: SocketAddr = "10.0.0.10:5000".parse().unwrap();
        let t0 = Instant::now();
        let mut sessions = Sessions::new();

        // 开机时钟停在 1970 年：首包 RegisterPk 直接放行，重复重放同一临时公钥被拒。
        assert!(sessions.accept_request(PEER, [1; KEY_LEN], 16_000, true, t0));
        assert!(!sessions.accept_request(PEER, [1; KEY_LEN], 16_000, true, t0));
        let (server, _) = pair(1);
        sessions.install(PEER.to_owned(), addr, 1, 16_000, server, t0);

        // 紧随其后的 RegisterPeer 与 NTP 向前跳变均通过，旧时间戳重放被拒。
        assert!(sessions.accept_request(
            PEER,
            [2; KEY_LEN],
            16_020,
            false,
            t0 + Duration::from_millis(20),
        ));
        assert!(!sessions.accept_request(
            PEER,
            [3; KEY_LEN],
            16_020,
            false,
            t0 + Duration::from_secs(1),
        ));
        assert!(sessions.accept_request(
            PEER,
            [4; KEY_LEN],
            1_797_945_000_000,
            false,
            t0 + Duration::from_secs(10),
        ));

        // 活跃保护期内，时间倒退的 RegisterPk 仍被拒绝。
        assert!(!sessions.accept_request(
            PEER,
            [5; KEY_LEN],
            1_797_944_900_000,
            true,
            t0 + Duration::from_secs(12),
        ));

        // 未通过业务校验的 RegisterPk 不得污染 slot.last_ts。
        assert!(sessions.accept_request(
            PEER,
            [6; KEY_LEN],
            u64::MAX,
            true,
            t0 + Duration::from_secs(12),
        ));
        assert!(sessions.accept_request(
            PEER,
            [7; KEY_LEN],
            1_797_945_010_000,
            false,
            t0 + Duration::from_secs(20),
        ));

        // 关机重启超过保护期且 clock-epoch 落后于关机前心跳：新临时公钥 RegisterPk 放行并重置水位。
        let t_reboot = t0 + Duration::from_secs(20) + REBOOT_RESET_GRACE;
        assert!(sessions.accept_request(PEER, [8; KEY_LEN], 1_797_944_800_000, true, t_reboot));
        let (server2, _) = pair(2);
        sessions.install(
            PEER.to_owned(),
            addr,
            1,
            1_797_944_800_000,
            server2,
            t_reboot,
        );
        assert!(sessions.accept_request(
            PEER,
            [9; KEY_LEN],
            1_797_944_800_020,
            false,
            t_reboot + Duration::from_millis(20),
        ));
    }
}
