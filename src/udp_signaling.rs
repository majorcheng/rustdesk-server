use hbb_common::{
    bytes::Bytes,
    protobuf::{SpecialFields, UnknownValueRef},
    rendezvous_proto::{
        FetchLocalAddr, NatType, PunchHole, PunchHoleRequest, PunchHoleResponse, PunchHoleSent,
    },
};

/// 未知字段编号：透传客户端多网卡 UDP 候选列表，避免修改共享的 hbb_common 子模块。
pub(crate) const FIELD_UDP_CANDIDATES: u32 = 1001;
pub(crate) const MAX_UDP_CANDIDATES_BYTES: usize = 256;

pub(crate) fn has_udp_candidates(fields: &SpecialFields) -> bool {
    matches!(
        fields.unknown_fields().get(FIELD_UDP_CANDIDATES),
        Some(UnknownValueRef::LengthDelimited(bytes))
            if !bytes.is_empty() && bytes.len() <= MAX_UDP_CANDIDATES_BYTES
    )
}

pub(crate) fn copy_udp_candidates(src: &SpecialFields, dst: &mut SpecialFields) {
    dst.mut_unknown_fields().remove(FIELD_UDP_CANDIDATES);
    if let Some(UnknownValueRef::LengthDelimited(bytes)) =
        src.unknown_fields().get(FIELD_UDP_CANDIDATES)
    {
        if !bytes.is_empty() && bytes.len() <= MAX_UDP_CANDIDATES_BYTES {
            dst.mut_unknown_fields()
                .add_length_delimited(FIELD_UDP_CANDIDATES, bytes.to_vec());
        }
    }
}

pub(crate) fn should_force_symmetric(
    always_use_relay: bool,
    peer_is_lan: bool,
    is_lan: bool,
    ph: &PunchHoleRequest,
) -> bool {
    if always_use_relay {
        return true;
    }
    (peer_is_lan ^ is_lan) && ph.udp_port <= 0 && !has_udp_candidates(&ph.special_fields)
}

pub(crate) fn build_punch_hole(
    ph: PunchHoleRequest,
    socket_addr: Bytes,
    relay_server: String,
    force_symmetric: bool,
) -> PunchHole {
    let mut out = PunchHole {
        socket_addr,
        nat_type: if force_symmetric {
            NatType::SYMMETRIC.into()
        } else {
            ph.nat_type
        },
        relay_server,
        udp_port: ph.udp_port,
        force_relay: ph.force_relay,
        upnp_port: ph.upnp_port,
        socket_addr_v6: ph.socket_addr_v6,
        ..Default::default()
    };
    copy_udp_candidates(&ph.special_fields, &mut out.special_fields);
    out
}

pub(crate) fn build_fetch_local_addr(
    ph: &PunchHoleRequest,
    socket_addr: Bytes,
    relay_server: String,
) -> FetchLocalAddr {
    let mut out = FetchLocalAddr {
        socket_addr,
        relay_server,
        socket_addr_v6: ph.socket_addr_v6.clone(),
        ..Default::default()
    };
    copy_udp_candidates(&ph.special_fields, &mut out.special_fields);
    out
}

pub(crate) fn build_punch_hole_response(
    phs: PunchHoleSent,
    encoded_addr: Bytes,
    pk: Bytes,
    relay_server: String,
    is_udp: bool,
) -> PunchHoleResponse {
    let mut out = PunchHoleResponse {
        socket_addr: encoded_addr,
        pk,
        relay_server,
        is_udp,
        upnp_port: phs.upnp_port,
        socket_addr_v6: phs.socket_addr_v6,
        ..Default::default()
    };
    if let Ok(t) = phs.nat_type.enum_value() {
        out.set_nat_type(t);
    }
    copy_udp_candidates(&phs.special_fields, &mut out.special_fields);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use hbb_common::protobuf::Message as _;

    #[test]
    fn punch_hole_preserves_udp_fields_and_candidates() {
        let mut req = PunchHoleRequest {
            id: "123456".to_owned(),
            nat_type: NatType::ASYMMETRIC.into(),
            udp_port: 54321,
            force_relay: true,
            socket_addr_v6: Bytes::from_static(b"v6-offer"),
            ..Default::default()
        };
        req.special_fields
            .mut_unknown_fields()
            .add_length_delimited(FIELD_UDP_CANDIDATES, vec![1, 2, 3, 4]);

        let raw = req.write_to_bytes().unwrap();
        let parsed = PunchHoleRequest::parse_from_bytes(&raw).unwrap();
        assert!(has_udp_candidates(&parsed.special_fields));
        assert!(!should_force_symmetric(false, true, false, &parsed));
        assert!(should_force_symmetric(true, true, false, &parsed));

        let ph = build_punch_hole(
            parsed,
            Bytes::from_static(b"peer"),
            "relay:21117".to_owned(),
            false,
        );
        let ph_raw = ph.write_to_bytes().unwrap();
        let ph_parsed = PunchHole::parse_from_bytes(&ph_raw).unwrap();
        assert_eq!(ph_parsed.udp_port, 54321);
        assert!(ph_parsed.force_relay);
        assert_eq!(&ph_parsed.socket_addr_v6[..], b"v6-offer");
        assert!(matches!(
            ph_parsed
                .special_fields
                .unknown_fields()
                .get(FIELD_UDP_CANDIDATES),
            Some(UnknownValueRef::LengthDelimited(b)) if b == &[1, 2, 3, 4]
        ));
    }

    #[test]
    fn oversized_candidates_are_dropped() {
        let mut req = PunchHoleRequest::default();
        req.special_fields
            .mut_unknown_fields()
            .add_length_delimited(FIELD_UDP_CANDIDATES, vec![0xaa; MAX_UDP_CANDIDATES_BYTES + 1]);
        assert!(!has_udp_candidates(&req.special_fields));
        assert!(should_force_symmetric(false, true, false, &req));

        let ph = build_punch_hole(req, Bytes::new(), String::new(), false);
        assert!(!has_udp_candidates(&ph.special_fields));
    }

    #[test]
    fn punch_hole_response_sets_is_udp_and_candidates() {
        let mut phs = PunchHoleSent {
            nat_type: NatType::ASYMMETRIC.into(),
            socket_addr_v6: Bytes::from_static(b"v6-ans"),
            ..Default::default()
        };
        phs.special_fields
            .mut_unknown_fields()
            .add_length_delimited(FIELD_UDP_CANDIDATES, vec![9, 8, 7]);
        let resp = build_punch_hole_response(
            phs,
            Bytes::from_static(b"addr"),
            Bytes::from_static(b"pk"),
            "relay:21117".to_owned(),
            true,
        );
        let raw = resp.write_to_bytes().unwrap();
        let parsed = PunchHoleResponse::parse_from_bytes(&raw).unwrap();
        assert!(parsed.is_udp);
        assert_eq!(parsed.nat_type(), NatType::ASYMMETRIC);
        assert_eq!(&parsed.socket_addr_v6[..], b"v6-ans");
        assert!(matches!(
            parsed
                .special_fields
                .unknown_fields()
                .get(FIELD_UDP_CANDIDATES),
            Some(UnknownValueRef::LengthDelimited(b)) if b == &[9, 8, 7]
        ));
    }
}
