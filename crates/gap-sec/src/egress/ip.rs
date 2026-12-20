//! IPv4/IPv6 CIDR matching and declarative IANA + embedded-IPv4 SSRF tables (`SEC-075`, `SEC-076`, `ADR-033`).

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

/// Reason an IP address was blocked by [`classify_blocked_ip`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum BlockedIpReason {
    /// Unspecified / "this network" range (`0.0.0.0/8`, `::`).
    Unspecified,
    /// Host loopback range (`127.0.0.0/8`, `::1`).
    Loopback,
    /// RFC 1918 private IPv4 ranges (`10/8`, `172.16/12`, `192.168/16`).
    PrivateRfc1918,
    /// RFC 4193 IPv6 Unique Local Addresses (`fc00::/7`) or deprecated site-local (`fec0::/10`).
    UniqueLocalIpv6,
    /// Link-local addresses (`169.254.0.0/16`, `fe80::/10`).
    LinkLocal,
    /// Well-known cloud instance metadata endpoints (`169.254.169.254`, `169.254.170.2`, `100.100.100.200`, `fd00:ec2::254`).
    CloudMetadata,
    /// Shared CGNAT range (`100.64.0.0/10`, RFC 6598).
    Cgnat,
    /// Multicast ranges (`224.0.0.0/4`, `ff00::/8`).
    Multicast,
    /// Benchmarking, documentation, IETF protocol assignments, reserved, or broadcast ranges.
    ReservedOrDocumentation,
    /// IPv6 transition/tunnel address embedding a blocked IPv4 target (IPv4-mapped, SIIT, NAT64, 6to4, Teredo, ISATAP, compatible).
    EmbeddedTunnelAddress,
}

impl fmt::Display for BlockedIpReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let msg = match self {
            Self::Unspecified => "unspecified address range",
            Self::Loopback => "loopback address range",
            Self::PrivateRfc1918 => "RFC 1918 private IPv4 range",
            Self::UniqueLocalIpv6 => "RFC 4193 unique-local IPv6 range",
            Self::LinkLocal => "link-local address range",
            Self::CloudMetadata => "cloud instance metadata endpoint",
            Self::Cgnat => "RFC 6598 CGNAT shared address space",
            Self::Multicast => "multicast address range",
            Self::ReservedOrDocumentation => "reserved or documentation address range",
            Self::EmbeddedTunnelAddress => "IPv6 transition/tunnel address wrapping blocked IPv4",
        };
        f.write_str(msg)
    }
}

/// Parsed IPv4 or IPv6 CIDR network prefix used in block-lists and branch `egress.allow[]` rules (`SEC-075`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CidrBlock {
    /// IPv4 network prefix (`network` already masked).
    V4 {
        /// Network address in host byte order with host bits zeroed.
        network: u32,
        /// Prefix length (`0..=32`).
        prefix: u8,
    },
    /// IPv6 network prefix (`network` already masked).
    V6 {
        /// Network address in host byte order with host bits zeroed.
        network: u128,
        /// Prefix length (`0..=128`).
        prefix: u8,
    },
}

impl CidrBlock {
    /// Constructs a canonical IPv4 CIDR block, masking host bits.
    #[must_use]
    pub const fn from_v4(addr: Ipv4Addr, prefix: u8) -> Option<Self> {
        if prefix > 32 {
            return None;
        }
        let bits = u32::from_be_bytes(addr.octets());
        let mask = v4_mask(prefix);
        Some(Self::V4 {
            network: bits & mask,
            prefix,
        })
    }

    /// Constructs a canonical IPv6 CIDR block, masking host bits.
    #[must_use]
    pub const fn from_v6(addr: Ipv6Addr, prefix: u8) -> Option<Self> {
        if prefix > 128 {
            return None;
        }
        let bits = u128::from_be_bytes(addr.octets());
        let mask = v6_mask(prefix);
        Some(Self::V6 {
            network: bits & mask,
            prefix,
        })
    }

    /// Parses a CIDR literal (or bare host IP, treated as `/32` or `/128`).
    ///
    /// # Errors
    ///
    /// Returns an error description when the address or prefix length is invalid.
    pub fn parse(raw: &str) -> Result<Self, String> {
        let trimmed = raw.trim();
        if let Some((ip_part, prefix_part)) = trimmed.split_once('/') {
            let prefix: u8 = prefix_part
                .parse()
                .map_err(|_| format!("invalid CIDR prefix `{prefix_part}`"))?;
            let ip = IpAddr::from_str(ip_part)
                .map_err(|_| format!("invalid CIDR address `{ip_part}`"))?;
            match ip {
                IpAddr::V4(v4) => Self::from_v4(v4, prefix)
                    .ok_or_else(|| format!("IPv4 CIDR prefix `{prefix}` out of range 0..=32")),
                IpAddr::V6(v6) => Self::from_v6(v6, prefix)
                    .ok_or_else(|| format!("IPv6 CIDR prefix `{prefix}` out of range 0..=128")),
            }
        } else {
            let ip = IpAddr::from_str(trimmed)
                .map_err(|_| format!("invalid IP/CIDR literal `{trimmed}`"))?;
            Ok(match ip {
                IpAddr::V4(v4) => Self::V4 {
                    network: u32::from_be_bytes(v4.octets()),
                    prefix: 32,
                },
                IpAddr::V6(v6) => Self::V6 {
                    network: u128::from_be_bytes(v6.octets()),
                    prefix: 128,
                },
            })
        }
    }

    /// Returns `true` when `ip` falls inside this CIDR prefix.
    ///
    /// Note: IPv4-mapped IPv6 addresses (`::ffff:a.b.c.d`) are also checked against IPv4 CIDRs.
    #[must_use]
    pub const fn contains(&self, ip: IpAddr) -> bool {
        match (*self, ip) {
            (Self::V4 { .. }, IpAddr::V4(v4)) => self.contains_v4(v4),
            (Self::V6 { .. }, IpAddr::V6(v6)) => self.contains_v6(v6),
            (Self::V4 { .. }, IpAddr::V6(v6)) => match extract_ipv4_mapped(v6) {
                Some(v4) => self.contains_v4(v4),
                None => false,
            },
            (Self::V6 { .. }, IpAddr::V4(_)) => false,
        }
    }

    /// Returns `true` when IPv4 address `v4` falls inside this IPv4 CIDR prefix.
    #[must_use]
    pub const fn contains_v4(&self, v4: Ipv4Addr) -> bool {
        match *self {
            Self::V4 { network, prefix } => {
                let bits = u32::from_be_bytes(v4.octets());
                (bits & v4_mask(prefix)) == network
            }
            Self::V6 { .. } => false,
        }
    }

    /// Returns `true` when IPv6 address `v6` falls inside this IPv6 CIDR prefix.
    #[must_use]
    pub const fn contains_v6(&self, v6: Ipv6Addr) -> bool {
        match *self {
            Self::V6 { network, prefix } => {
                let bits = u128::from_be_bytes(v6.octets());
                (bits & v6_mask(prefix)) == network
            }
            Self::V4 { .. } => false,
        }
    }

    /// Returns `true` when every address in `self` is contained within `supernet`.
    #[must_use]
    pub const fn is_subset_of(&self, supernet: &Self) -> bool {
        match (*self, *supernet) {
            (
                Self::V4 {
                    network: a_net,
                    prefix: a_pref,
                },
                Self::V4 {
                    network: b_net,
                    prefix: b_pref,
                },
            ) => a_pref >= b_pref && (a_net & v4_mask(b_pref)) == b_net,
            (
                Self::V6 {
                    network: a_net,
                    prefix: a_pref,
                },
                Self::V6 {
                    network: b_net,
                    prefix: b_pref,
                },
            ) => a_pref >= b_pref && (a_net & v6_mask(b_pref)) == b_net,
            _ => false,
        }
    }

    /// Returns `true` when `self` and `other` share at least one IP address.
    #[must_use]
    pub const fn overlaps(&self, other: &Self) -> bool {
        self.is_subset_of(other) || other.is_subset_of(self)
    }
}

const PERMITTED_LAN_CIDRS: [CidrBlock; 7] = [
    CidrBlock::V4 {
        network: u32::from_be_bytes([10, 0, 0, 0]),
        prefix: 8,
    },
    CidrBlock::V4 {
        network: u32::from_be_bytes([172, 16, 0, 0]),
        prefix: 12,
    },
    CidrBlock::V4 {
        network: u32::from_be_bytes([192, 168, 0, 0]),
        prefix: 16,
    },
    CidrBlock::V4 {
        network: u32::from_be_bytes([100, 64, 0, 0]),
        prefix: 10,
    },
    CidrBlock::V4 {
        network: u32::from_be_bytes([127, 0, 0, 0]),
        prefix: 8,
    },
    CidrBlock::V6 {
        network: 0xfc00_u128 << 112,
        prefix: 7,
    },
    CidrBlock::V6 {
        network: 1,
        prefix: 128,
    },
];

const IMDS_EXACT_V4_LIST: [CidrBlock; 3] = [
    CidrBlock::V4 {
        network: u32::from_be_bytes([169, 254, 169, 254]),
        prefix: 32,
    },
    CidrBlock::V4 {
        network: u32::from_be_bytes([169, 254, 170, 2]),
        prefix: 32,
    },
    CidrBlock::V4 {
        network: u32::from_be_bytes([100, 100, 100, 200]),
        prefix: 32,
    },
];

const IMDS_EXACT_V6: CidrBlock = CidrBlock::V6 {
    network: 0xfd00_0ec2_0000_0000_0000_0000_0000_0254,
    prefix: 128,
};

/// Returns `true` when `cidr` is a wildcard prefix (`/0`) or overlaps any forbidden cloud IMDS
/// endpoint (`SEC-075`, `FED-026`).
#[must_use]
pub(crate) fn is_wildcard_or_imds_cidr(cidr: &CidrBlock) -> bool {
    let is_wildcard = matches!(
        *cidr,
        CidrBlock::V4 { prefix: 0, .. } | CidrBlock::V6 { prefix: 0, .. }
    );
    is_wildcard
        || IMDS_EXACT_V4_LIST.iter().any(|imds| cidr.overlaps(imds))
        || cidr.overlaps(&IMDS_EXACT_V6)
}

/// Validates that `cidr` lies strictly within RFC 1918 / RFC 4193 / RFC 6598 / explicit loopback
/// address space and does not overlap an IMDS address (`FED-026`).
///
/// # Errors
///
/// Returns an error description when `cidr` falls outside permitted local LAN space or overlaps IMDS.
pub fn validate_offline_lan_cidr(cidr: &CidrBlock) -> Result<(), String> {
    if is_wildcard_or_imds_cidr(cidr) {
        return Err(format!(
            "offline LAN allow CIDR `{cidr}` is a wildcard or overlaps a forbidden cloud IMDS endpoint"
        ));
    }
    if PERMITTED_LAN_CIDRS
        .iter()
        .any(|allowed| cidr.is_subset_of(allowed))
    {
        return Ok(());
    }
    Err(format!(
        "offline LAN allow CIDR `{cidr}` must lie strictly inside RFC 1918, RFC 4193, RFC 6598, or loopback"
    ))
}

/// Returns `true` when `reason` MUST stay unconditionally blocked even in paired offline LAN mode
/// (`FED-026`: cloud IMDS, unspecified, multicast, link-local, reserved/documentation, embedded tunnels).
#[must_use]
pub const fn is_unconditionally_blocked_in_lan(reason: BlockedIpReason) -> bool {
    !matches!(
        reason,
        BlockedIpReason::PrivateRfc1918
            | BlockedIpReason::UniqueLocalIpv6
            | BlockedIpReason::Cgnat
            | BlockedIpReason::Loopback
    )
}

impl fmt::Display for CidrBlock {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::V4 { network, prefix } => {
                let addr = Ipv4Addr::from(*network);
                write!(f, "{addr}/{prefix}")
            }
            Self::V6 { network, prefix } => {
                let addr = Ipv6Addr::from(*network);
                write!(f, "{addr}/{prefix}")
            }
        }
    }
}

/// Declarative entry in the IANA special-purpose and cloud-metadata IP block-lists (`SEC-075`, `ADR-033`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct BlockedRange {
    /// Canonical masked CIDR block.
    pub cidr: CidrBlock,
    /// Classification reason returned when a candidate address matches [`Self::cidr`].
    pub reason: BlockedIpReason,
    /// Human-readable IANA / RFC provenance label for security auditing.
    pub label: &'static str,
}

/// Declarative IPv6 transition/tunnel form that embeds one or more IPv4 addresses (`SEC-075`, `ADR-033`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EmbeddedIpv4Encoding {
    /// IPv4-mapped IPv6 (`::ffff:0:0/96`, RFC 4291).
    Ipv4Mapped,
    /// IPv4-translated SIIT (`::ffff:0:0:0/96`, RFC 2765).
    SiitTranslated,
    /// Deprecated IPv4-compatible (`::/96`, excluding `::` and `::1`, RFC 4291).
    Ipv4Compatible,
    /// NAT64 well-known prefix (`64:ff9b::/96`, RFC 6052).
    Nat64WellKnown,
    /// NAT64 local-use prefix (`64:ff9b:1::/48`, RFC 8215 / RFC 6052 `/96`, `/48`, and `/64` positions).
    Nat64LocalUse,
    /// 6to4 (`2002::/16`, IPv4 in bits `16..48`, RFC 3056).
    SixToFour,
    /// Teredo (`2001:0000::/32`, server IPv4 in bits `32..64`, XOR-inverted client IPv4 in bits `96..128`, RFC 4380).
    Teredo,
    /// ISATAP interface ID (`*::0000:5efe:w.x.y.z` and u/g variants `0x0000`/`0x0100`/`0x0200`/`0x0300`, RFC 5214).
    Isatap,
}

impl EmbeddedIpv4Encoding {
    /// Short human-readable label for this embedded-IPv4 form.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Ipv4Mapped => "IPv4-mapped (::ffff:0:0/96, RFC 4291)",
            Self::SiitTranslated => "SIIT IPv4-translated (::ffff:0:0:0/96, RFC 2765)",
            Self::Ipv4Compatible => "IPv4-compatible (::/96 excl. :: and ::1, RFC 4291)",
            Self::Nat64WellKnown => "NAT64 well-known (64:ff9b::/96, RFC 6052)",
            Self::Nat64LocalUse => "NAT64 local-use (64:ff9b:1::/48, RFC 8215 / RFC 6052)",
            Self::SixToFour => "6to4 (2002::/16, RFC 3056)",
            Self::Teredo => "Teredo (2001:0000::/32, RFC 4380)",
            Self::Isatap => "ISATAP (*::0[0-3]00:5efe:a.b.c.d, RFC 5214)",
        }
    }

    /// Extracts up to three candidate embedded IPv4 addresses carried by `v6` under this encoding.
    #[must_use]
    pub const fn extract(self, v6: Ipv6Addr) -> [Option<Ipv4Addr>; 3] {
        let s = v6.segments();
        match self {
            Self::Ipv4Mapped => [extract_ipv4_mapped(v6), None, None],
            Self::SiitTranslated => {
                if s[0] == 0 && s[1] == 0 && s[2] == 0 && s[3] == 0 && s[4] == 0xffff && s[5] == 0 {
                    let low32 = ((s[6] as u32) << 16) | (s[7] as u32);
                    [Some(v4_from_bits(low32)), None, None]
                } else {
                    [None, None, None]
                }
            }
            Self::Ipv4Compatible => {
                if s[0] == 0 && s[1] == 0 && s[2] == 0 && s[3] == 0 && s[4] == 0 && s[5] == 0 {
                    let low32 = ((s[6] as u32) << 16) | (s[7] as u32);
                    if low32 > 1 {
                        return [Some(v4_from_bits(low32)), None, None];
                    }
                }
                [None, None, None]
            }
            Self::Nat64WellKnown => {
                if s[0] == 0x0064
                    && s[1] == 0xff9b
                    && s[2] == 0
                    && s[3] == 0
                    && s[4] == 0
                    && s[5] == 0
                {
                    let low32 = ((s[6] as u32) << 16) | (s[7] as u32);
                    [Some(v4_from_bits(low32)), None, None]
                } else {
                    [None, None, None]
                }
            }
            Self::Nat64LocalUse => {
                if s[0] == 0x0064 && s[1] == 0xff9b && s[2] == 0x0001 {
                    let low = if s[6] != 0 || s[7] != 0 || (s[3] == 0 && s[4] == 0 && s[5] == 0) {
                        let low32 = ((s[6] as u32) << 16) | (s[7] as u32);
                        Some(v4_from_bits(low32))
                    } else {
                        None
                    };
                    // RFC 6052 §2.2 PL=48: bits 48..64 (s[3]), u=0 at bits 64..72 (s[4] >> 8),
                    // bits 72..88 (low byte of s[4], high byte of s[5]).
                    let pl48 = if s[3] != 0 && (s[4] >> 8) == 0 {
                        let b = [
                            (s[3] >> 8) as u8,
                            (s[3] & 0xff) as u8,
                            (s[4] & 0xff) as u8,
                            (s[5] >> 8) as u8,
                        ];
                        Some(Ipv4Addr::new(b[0], b[1], b[2], b[3]))
                    } else {
                        None
                    };
                    // RFC 6052 §2.2 PL=64: u=0 at bits 64..72 (s[4] >> 8), IPv4 in bits 72..104.
                    let pl64 = if s[3] == 0 && (s[4] >> 8) == 0 && (s[4] != 0 || s[5] != 0) {
                        let b = [
                            (s[4] & 0xff) as u8,
                            (s[5] >> 8) as u8,
                            (s[5] & 0xff) as u8,
                            (s[6] >> 8) as u8,
                        ];
                        Some(Ipv4Addr::new(b[0], b[1], b[2], b[3]))
                    } else {
                        None
                    };
                    [low, pl48, pl64]
                } else {
                    [None, None, None]
                }
            }
            Self::SixToFour => {
                if s[0] == 0x2002 {
                    let bits = ((s[1] as u32) << 16) | (s[2] as u32);
                    [Some(v4_from_bits(bits)), None, None]
                } else {
                    [None, None, None]
                }
            }
            Self::Teredo => {
                if s[0] == 0x2001 && s[1] == 0x0000 {
                    let server_bits = ((s[2] as u32) << 16) | (s[3] as u32);
                    let obfuscated_client = ((s[6] as u32) << 16) | (s[7] as u32);
                    [
                        Some(v4_from_bits(!obfuscated_client)),
                        Some(v4_from_bits(server_bits)),
                        None,
                    ]
                } else {
                    [None, None, None]
                }
            }
            Self::Isatap => {
                // RFC 5214 §6.1: bits 64..80 permit u/g bit variants `0x0000`, `0x0100`, `0x0200`,
                // and `0x0300`, followed by `0x5efe` in segment 5 and the embedded IPv4 in `s[6..=7]`.
                if (s[4] & 0xfcff) == 0 && s[5] == 0x5efe {
                    let low32 = ((s[6] as u32) << 16) | (s[7] as u32);
                    [Some(v4_from_bits(low32)), None, None]
                } else {
                    [None, None, None]
                }
            }
        }
    }
}

/// Complete declarative table of blocked IPv4 cloud-metadata endpoints and IANA IPv4 Special-Purpose
/// non-globally-reachable ranges (RFC 6890 and subsequent updates, `SEC-075`, `ADR-033`).
///
/// Entries are evaluated in order; exact cloud-metadata `/32` endpoints precede their containing
/// link-local/CGNAT prefixes so diagnostics distinguish [`BlockedIpReason::CloudMetadata`].
pub const BLOCKED_IPV4_RANGES: &[BlockedRange] = &[
    // Exact cloud instance metadata endpoints (precede containing ranges for reason precision).
    BlockedRange {
        cidr: v4_cidr([169, 254, 169, 254], 32),
        reason: BlockedIpReason::CloudMetadata,
        label: "AWS/GCP/Azure/OpenStack IMDS",
    },
    BlockedRange {
        cidr: v4_cidr([169, 254, 170, 2], 32),
        reason: BlockedIpReason::CloudMetadata,
        label: "AWS ECS Task Metadata",
    },
    BlockedRange {
        cidr: v4_cidr([100, 100, 100, 200], 32),
        reason: BlockedIpReason::CloudMetadata,
        label: "Alibaba Cloud IMDS",
    },
    // IANA IPv4 Special-Purpose Address Registry (all non-globally-reachable blocks).
    BlockedRange {
        cidr: v4_cidr([0, 0, 0, 0], 8),
        reason: BlockedIpReason::Unspecified,
        label: "This network (RFC 791 / RFC 1122)",
    },
    BlockedRange {
        cidr: v4_cidr([10, 0, 0, 0], 8),
        reason: BlockedIpReason::PrivateRfc1918,
        label: "Private-Use (RFC 1918)",
    },
    BlockedRange {
        cidr: v4_cidr([100, 64, 0, 0], 10),
        reason: BlockedIpReason::Cgnat,
        label: "Shared Address Space / CGNAT (RFC 6598)",
    },
    BlockedRange {
        cidr: v4_cidr([127, 0, 0, 0], 8),
        reason: BlockedIpReason::Loopback,
        label: "Loopback (RFC 1122)",
    },
    BlockedRange {
        cidr: v4_cidr([169, 254, 0, 0], 16),
        reason: BlockedIpReason::LinkLocal,
        label: "Link-Local (RFC 3927)",
    },
    BlockedRange {
        cidr: v4_cidr([172, 16, 0, 0], 12),
        reason: BlockedIpReason::PrivateRfc1918,
        label: "Private-Use (RFC 1918)",
    },
    BlockedRange {
        cidr: v4_cidr([192, 0, 0, 0], 24),
        reason: BlockedIpReason::ReservedOrDocumentation,
        label: "IETF Protocol Assignments (RFC 6890)",
    },
    BlockedRange {
        cidr: v4_cidr([192, 0, 2, 0], 24),
        reason: BlockedIpReason::ReservedOrDocumentation,
        label: "Documentation TEST-NET-1 (RFC 5737)",
    },
    BlockedRange {
        cidr: v4_cidr([192, 88, 99, 0], 24),
        reason: BlockedIpReason::ReservedOrDocumentation,
        label: "Deprecated 6to4 Relay Anycast (RFC 7526)",
    },
    BlockedRange {
        cidr: v4_cidr([192, 168, 0, 0], 16),
        reason: BlockedIpReason::PrivateRfc1918,
        label: "Private-Use (RFC 1918)",
    },
    BlockedRange {
        cidr: v4_cidr([198, 18, 0, 0], 15),
        reason: BlockedIpReason::ReservedOrDocumentation,
        label: "Benchmarking (RFC 2544)",
    },
    BlockedRange {
        cidr: v4_cidr([198, 51, 100, 0], 24),
        reason: BlockedIpReason::ReservedOrDocumentation,
        label: "Documentation TEST-NET-2 (RFC 5737)",
    },
    BlockedRange {
        cidr: v4_cidr([203, 0, 113, 0], 24),
        reason: BlockedIpReason::ReservedOrDocumentation,
        label: "Documentation TEST-NET-3 (RFC 5737)",
    },
    BlockedRange {
        cidr: v4_cidr([224, 0, 0, 0], 4),
        reason: BlockedIpReason::Multicast,
        label: "Multicast (RFC 5771)",
    },
    BlockedRange {
        cidr: v4_cidr([255, 255, 255, 255], 32),
        reason: BlockedIpReason::ReservedOrDocumentation,
        label: "Limited Broadcast (RFC 919 / RFC 8190)",
    },
    BlockedRange {
        cidr: v4_cidr([240, 0, 0, 0], 4),
        reason: BlockedIpReason::ReservedOrDocumentation,
        label: "Reserved for Future Use (RFC 1112)",
    },
];

/// Globally-reachable IANA IPv6 sub-allocations carved out of `2001::/23` (plus Teredo `2001::/32`,
/// whose embedded IPv4 addresses are validated first via [`EMBEDDED_IPV4_ENCODINGS`]).
pub const IPV6_PROTOCOL_GLOBAL_EXCEPTIONS: &[(CidrBlock, &str)] = &[
    (
        v6_cidr([0x2001, 0, 0, 0, 0, 0, 0, 0], 32),
        "Teredo (RFC 4380; embedded client/server IPv4 validated separately)",
    ),
    (
        v6_cidr([0x2001, 1, 0, 0, 0, 0, 0, 1], 128),
        "Port Control Protocol Anycast (RFC 7723)",
    ),
    (
        v6_cidr([0x2001, 1, 0, 0, 0, 0, 0, 2], 128),
        "Traversal Using Relays around NAT Anycast (RFC 8155)",
    ),
    (
        v6_cidr([0x2001, 1, 0, 0, 0, 0, 0, 3], 128),
        "DNS-SD Anycast (RFC 9665)",
    ),
    (v6_cidr([0x2001, 3, 0, 0, 0, 0, 0, 0], 32), "AMT (RFC 7450)"),
    (
        v6_cidr([0x2001, 4, 0x0112, 0, 0, 0, 0, 0], 48),
        "AS112-v6 (RFC 7535)",
    ),
    (
        v6_cidr([0x2001, 0x0020, 0, 0, 0, 0, 0, 0], 28),
        "ORCHIDv2 (RFC 7343)",
    ),
    (
        v6_cidr([0x2001, 0x0030, 0, 0, 0, 0, 0, 0], 28),
        "Drone Remote ID Protocol Entity Tags / DETs (RFC 9374)",
    ),
];

/// Complete declarative table of blocked IPv6 cloud-metadata endpoints and IANA IPv6 Special-Purpose
/// non-globally-reachable ranges (RFC 6890 through RFC 9637 / RFC 9780, `SEC-075`, `ADR-033`).
///
/// Evaluated after [`EMBEDDED_IPV4_ENCODINGS`] and [`IPV6_PROTOCOL_GLOBAL_EXCEPTIONS`].
pub const BLOCKED_IPV6_RANGES: &[BlockedRange] = &[
    // Exact cloud instance metadata endpoint (precedes `fc00::/7` ULA for reason precision).
    BlockedRange {
        cidr: v6_cidr([0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254], 128),
        reason: BlockedIpReason::CloudMetadata,
        label: "AWS EC2 IPv6 IMDS",
    },
    // IANA IPv6 Special-Purpose Address Registry (all non-globally-reachable blocks).
    BlockedRange {
        cidr: v6_cidr([0, 0, 0, 0, 0, 0, 0, 0], 128),
        reason: BlockedIpReason::Unspecified,
        label: "Unspecified Address (RFC 4291)",
    },
    BlockedRange {
        cidr: v6_cidr([0, 0, 0, 0, 0, 0, 0, 1], 128),
        reason: BlockedIpReason::Loopback,
        label: "Loopback Address (RFC 4291)",
    },
    BlockedRange {
        cidr: v6_cidr([0x0064, 0xff9b, 1, 0, 0, 0, 0, 0], 48),
        reason: BlockedIpReason::ReservedOrDocumentation,
        label: "IPv4-IPv6 Translation Local-Use (RFC 8215)",
    },
    BlockedRange {
        cidr: v6_cidr([0x0100, 0, 0, 0, 0, 0, 0, 0], 64),
        reason: BlockedIpReason::ReservedOrDocumentation,
        label: "Discard-Only Address Block (RFC 6666)",
    },
    BlockedRange {
        cidr: v6_cidr([0x0100, 0, 0, 1, 0, 0, 0, 0], 64),
        reason: BlockedIpReason::ReservedOrDocumentation,
        label: "Dummy IPv6 Prefix (RFC 9780)",
    },
    BlockedRange {
        cidr: v6_cidr([0x2001, 2, 0, 0, 0, 0, 0, 0], 48),
        reason: BlockedIpReason::ReservedOrDocumentation,
        label: "Benchmarking (RFC 5180)",
    },
    BlockedRange {
        cidr: v6_cidr([0x2001, 0x0010, 0, 0, 0, 0, 0, 0], 28),
        reason: BlockedIpReason::ReservedOrDocumentation,
        label: "Deprecated ORCHID (RFC 4843)",
    },
    BlockedRange {
        cidr: v6_cidr([0x2001, 0, 0, 0, 0, 0, 0, 0], 23),
        reason: BlockedIpReason::ReservedOrDocumentation,
        label: "IETF Protocol Assignments (RFC 2928, excl. globally-reachable sub-allocations)",
    },
    BlockedRange {
        cidr: v6_cidr([0x2001, 0x0db8, 0, 0, 0, 0, 0, 0], 32),
        reason: BlockedIpReason::ReservedOrDocumentation,
        label: "Documentation (RFC 3849)",
    },
    BlockedRange {
        cidr: v6_cidr([0x3fff, 0, 0, 0, 0, 0, 0, 0], 20),
        reason: BlockedIpReason::ReservedOrDocumentation,
        label: "Documentation (RFC 9637)",
    },
    BlockedRange {
        cidr: v6_cidr([0x5f00, 0, 0, 0, 0, 0, 0, 0], 16),
        reason: BlockedIpReason::ReservedOrDocumentation,
        label: "Segment Routing SRv6 SIDs (RFC 9602)",
    },
    BlockedRange {
        cidr: v6_cidr([0xfc00, 0, 0, 0, 0, 0, 0, 0], 7),
        reason: BlockedIpReason::UniqueLocalIpv6,
        label: "Unique-Local (RFC 4193)",
    },
    BlockedRange {
        cidr: v6_cidr([0xfe80, 0, 0, 0, 0, 0, 0, 0], 10),
        reason: BlockedIpReason::LinkLocal,
        label: "Link-Local Unicast (RFC 4291)",
    },
    BlockedRange {
        cidr: v6_cidr([0xfec0, 0, 0, 0, 0, 0, 0, 0], 10),
        reason: BlockedIpReason::UniqueLocalIpv6,
        label: "Deprecated Site-Local (RFC 3879)",
    },
    BlockedRange {
        cidr: v6_cidr([0xff00, 0, 0, 0, 0, 0, 0, 0], 8),
        reason: BlockedIpReason::Multicast,
        label: "Multicast (RFC 4291)",
    },
];

/// Complete declarative table of IPv6 embedded-IPv4 transition encodings checked recursively against
/// [`BLOCKED_IPV4_RANGES`] (`SEC-075`, `ADR-033`).
pub const EMBEDDED_IPV4_ENCODINGS: &[EmbeddedIpv4Encoding] = &[
    EmbeddedIpv4Encoding::Ipv4Mapped,
    EmbeddedIpv4Encoding::SiitTranslated,
    EmbeddedIpv4Encoding::Ipv4Compatible,
    EmbeddedIpv4Encoding::Nat64WellKnown,
    EmbeddedIpv4Encoding::Nat64LocalUse,
    EmbeddedIpv4Encoding::SixToFour,
    EmbeddedIpv4Encoding::Teredo,
    EmbeddedIpv4Encoding::Isatap,
];

const fn v4_mask(prefix: u8) -> u32 {
    if prefix == 0 {
        0
    } else {
        u32::MAX << (32 - prefix)
    }
}

const fn v6_mask(prefix: u8) -> u128 {
    if prefix == 0 {
        0
    } else {
        u128::MAX << (128 - prefix)
    }
}

const fn v4_cidr(octets: [u8; 4], prefix: u8) -> CidrBlock {
    let bits = u32::from_be_bytes(octets);
    let mask = v4_mask(prefix);
    CidrBlock::V4 {
        network: bits & mask,
        prefix,
    }
}

const fn v6_cidr(segments: [u16; 8], prefix: u8) -> CidrBlock {
    let mut bytes = [0_u8; 16];
    let mut i = 0;
    while i < 8 {
        let seg = segments[i].to_be_bytes();
        bytes[i * 2] = seg[0];
        bytes[i * 2 + 1] = seg[1];
        i += 1;
    }
    let bits = u128::from_be_bytes(bytes);
    let mask = v6_mask(prefix);
    CidrBlock::V6 {
        network: bits & mask,
        prefix,
    }
}

const fn extract_ipv4_mapped(v6: Ipv6Addr) -> Option<Ipv4Addr> {
    let s = v6.segments();
    if s[0] == 0 && s[1] == 0 && s[2] == 0 && s[3] == 0 && s[4] == 0 && s[5] == 0xffff {
        let hi = s[6].to_be_bytes();
        let lo = s[7].to_be_bytes();
        Some(Ipv4Addr::new(hi[0], hi[1], lo[0], lo[1]))
    } else {
        None
    }
}

const fn v4_from_bits(bits: u32) -> Ipv4Addr {
    let b = bits.to_be_bytes();
    Ipv4Addr::new(b[0], b[1], b[2], b[3])
}

/// Classifies whether `ip` belongs to a blocked SSRF destination range (`SEC-075`, `ADR-033`).
///
/// Returns `None` only for globally routable unicast addresses free of dangerous embedded IPv4
/// tunnels or metadata endpoints.
#[must_use]
pub const fn classify_blocked_ip(ip: IpAddr) -> Option<BlockedIpReason> {
    match ip {
        IpAddr::V4(v4) => classify_blocked_v4(v4),
        IpAddr::V6(v6) => classify_blocked_v6(v6),
    }
}

const fn classify_blocked_v4(v4: Ipv4Addr) -> Option<BlockedIpReason> {
    let mut idx = 0;
    while idx < BLOCKED_IPV4_RANGES.len() {
        if BLOCKED_IPV4_RANGES[idx].cidr.contains_v4(v4) {
            return Some(BLOCKED_IPV4_RANGES[idx].reason);
        }
        idx += 1;
    }
    None
}

const fn classify_blocked_v6(v6: Ipv6Addr) -> Option<BlockedIpReason> {
    // 1. Evaluate every embedded-IPv4 encoding recursively against `BLOCKED_IPV4_RANGES` so compound
    //    encodings (e.g. 6to4 or globally-reachable prefixes carrying an ISATAP interface ID, or
    //    NAT64 local-use carrying cloud metadata) are caught with exact classification.
    let mut blocked_tunnel = false;
    let mut enc_idx = 0;
    while enc_idx < EMBEDDED_IPV4_ENCODINGS.len() {
        let candidates = EMBEDDED_IPV4_ENCODINGS[enc_idx].extract(v6);
        let mut c_idx = 0;
        while c_idx < candidates.len() {
            if let Some(embedded) = candidates[c_idx]
                && let Some(inner_reason) = classify_blocked_v4(embedded)
            {
                if matches!(inner_reason, BlockedIpReason::CloudMetadata) {
                    return Some(BlockedIpReason::CloudMetadata);
                }
                blocked_tunnel = true;
            }
            c_idx += 1;
        }
        enc_idx += 1;
    }
    if blocked_tunnel {
        return Some(BlockedIpReason::EmbeddedTunnelAddress);
    }

    // 2. Honor IANA globally-reachable sub-allocations inside `2001::/23` (plus public Teredo
    //    already validated in step 1).
    let mut exc_idx = 0;
    while exc_idx < IPV6_PROTOCOL_GLOBAL_EXCEPTIONS.len() {
        if IPV6_PROTOCOL_GLOBAL_EXCEPTIONS[exc_idx].0.contains_v6(v6) {
            return None;
        }
        exc_idx += 1;
    }

    // 3. Check complete IANA IPv6 Special-Purpose & cloud-metadata block-list table.
    let mut idx = 0;
    while idx < BLOCKED_IPV6_RANGES.len() {
        if BLOCKED_IPV6_RANGES[idx].cidr.contains_v6(v6) {
            return Some(BLOCKED_IPV6_RANGES[idx].reason);
        }
        idx += 1;
    }

    None
}
