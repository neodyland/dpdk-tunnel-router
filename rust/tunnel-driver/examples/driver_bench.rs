//! Microbenchmark for the Rust tunnel drivers (development tool).
//!
//! Measures encapsulation and decapsulation of one Ethernet frame, which is
//! the per-packet work the C data plane pays when a Rust driver is loaded as
//! a plugin:
//!
//!   cargo run --release --example driver_bench
//!
//! Cycles come from the invariant TSC so the numbers are comparable with the
//! C benchmarks (`make -C core bench`, `fragbench`).  Best of several rounds,
//! matching how the C benches discard disturbed rounds.

use std::hint::black_box;

use tunnel_driver::driver::{Family, OuterFlow, TunnelDriver};
use tunnel_driver::etherip::EtherIpDriver;
use tunnel_driver::frame::Frame;

const ITERS: usize = 1_000_000;
const ROUNDS: usize = 7;
const HEADROOM: usize = 128;
const FRAME_LEN: usize = 1500;

#[cfg(target_arch = "x86_64")]
#[inline]
fn tsc() -> u64 {
    unsafe { core::arch::x86_64::_rdtsc() }
}

#[cfg(not(target_arch = "x86_64"))]
#[inline]
fn tsc() -> u64 {
    0
}

fn inner_frame() -> Vec<u8> {
    let mut v = vec![0u8; FRAME_LEN];
    v[..6].copy_from_slice(&[0x02, 0, 0, 0, 0, 1]);
    v[6..12].copy_from_slice(&[0x02, 0, 0, 0, 0, 2]);
    v[12..14].copy_from_slice(&[0x08, 0x00]);
    v[14] = 0x45;
    let total = (FRAME_LEN - 14) as u16;
    v[16..18].copy_from_slice(&total.to_be_bytes());
    for (i, b) in v.iter_mut().enumerate().skip(34) {
        *b = (i & 0xff) as u8;
    }
    v
}

/* Candidate checksum implementations, measured in isolation so the choice in
 * the driver is made on numbers rather than on looks. */
fn csum_pairs(data: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let mut chunks = data.chunks_exact(2);
    for c in &mut chunks {
        sum += u16::from_be_bytes([c[0], c[1]]) as u32;
    }
    if let [last] = chunks.remainder() {
        sum += (*last as u32) << 8;
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

fn csum_u32(data: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let mut i = 0;
    while i + 4 <= data.len() {
        let w = unsafe { (data.as_ptr().add(i) as *const u32).read_unaligned() };
        let w = u32::from_be(w);
        sum += (w >> 16) + (w & 0xffff);
        i += 4;
    }
    match data.len() - i {
        2 => sum += u16::from_be_bytes([data[i], data[i + 1]]) as u32,
        1 => sum += (data[i] as u32) << 8,
        _ => {}
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

fn csum_u64(data: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let mut i = 0;
    while i + 8 <= data.len() {
        let w = unsafe { (data.as_ptr().add(i) as *const u64).read_unaligned() };
        let w = u64::from_be(w);
        sum += ((w >> 48) as u32)
            + (((w >> 32) & 0xffff) as u32)
            + (((w >> 16) & 0xffff) as u32)
            + ((w & 0xffff) as u32);
        i += 8;
    }
    while i + 2 <= data.len() {
        sum += u16::from_be_bytes([data[i], data[i + 1]]) as u32;
        i += 2;
    }
    if i < data.len() {
        sum += (data[i] as u32) << 8;
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

fn bench<F: FnMut()>(mut f: F) -> f64 {
    let mut best = f64::MAX;
    for _ in 0..ROUNDS {
        let t0 = tsc();
        for _ in 0..ITERS {
            f();
        }
        let cyc = (tsc().wrapping_sub(t0)) as f64 / ITERS as f64;
        if cyc < best {
            best = cyc;
        }
    }
    best
}

fn main() {
    let inner = inner_frame();
    let v4 = OuterFlow::new(
        "198.51.100.1".parse().unwrap(),
        "198.51.100.2".parse().unwrap(),
    )
    .with_tunnel_id(0x12345);
    let v6 = OuterFlow::new(
        "2001:db8::1".parse().unwrap(),
        "2001:db8::2".parse().unwrap(),
    )
    .with_tunnel_id(0x12345);
    let drv = EtherIpDriver::etherip();
    let drv6 = EtherIpDriver::etherip6();

    let mut buf = vec![0u8; HEADROOM + FRAME_LEN];
    buf[HEADROOM..].copy_from_slice(&inner);

    let encap4 = bench(|| {
        let mut f = Frame::new(&mut buf, HEADROOM, FRAME_LEN).unwrap();
        drv.encapsulate(&mut f, &v4).unwrap();
        black_box(f.offset());
    });
    let encap6 = bench(|| {
        let mut f = Frame::new(&mut buf, HEADROOM, FRAME_LEN).unwrap();
        drv6.encapsulate(&mut f, &v6).unwrap();
        black_box(f.offset());
    });

    /* Build encapsulated packets once, then measure the decapsulation side. */
    let mut outer4 = vec![0u8; HEADROOM + FRAME_LEN + 22];
    outer4[HEADROOM..HEADROOM + FRAME_LEN].copy_from_slice(&inner);
    let (off4, len4) = {
        let mut f = Frame::new(&mut outer4, HEADROOM, FRAME_LEN).unwrap();
        drv.encapsulate(&mut f, &v4).unwrap();
        (f.offset(), f.len())
    };
    let mut outer6 = vec![0u8; HEADROOM + FRAME_LEN + 42];
    outer6[HEADROOM..HEADROOM + FRAME_LEN].copy_from_slice(&inner);
    let (off6, len6) = {
        let mut f = Frame::new(&mut outer6, HEADROOM, FRAME_LEN).unwrap();
        drv6.encapsulate(&mut f, &v6).unwrap();
        (f.offset(), f.len())
    };

    let decap4 = bench(|| {
        let mut f = Frame::new(&mut outer4, off4, len4).unwrap();
        let info = drv.decapsulate(&mut f).unwrap();
        black_box(info.inner_offset);
    });
    let decap6 = bench(|| {
        let mut f = Frame::new(&mut outer6, off6, len6).unwrap();
        let info = drv6.decapsulate(&mut f).unwrap();
        black_box(info.inner_offset);
    });

    assert_eq!(v4.family(), Family::V4);
    println!(
        "etherip driver, {} byte frame, best of {} rounds",
        FRAME_LEN, ROUNDS
    );
    println!("  encapsulate v4  {encap4:8.2} cyc/pkt");
    println!("  encapsulate v6  {encap6:8.2} cyc/pkt");
    println!("  decapsulate v4  {decap4:8.2} cyc/pkt");
    println!("  decapsulate v6  {decap6:8.2} cyc/pkt");

    /* 20 byte IPv4 header checksum candidates. */
    let hdr = [
        0x45u8, 0, 0, 54, 0x12, 0x34, 0, 0, 64, 17, 0, 0, 192, 0, 2, 1, 198, 51, 100, 2,
    ];
    let a = bench(|| {
        black_box(csum_pairs(black_box(&hdr)));
    });
    let b = bench(|| {
        black_box(csum_u32(black_box(&hdr)));
    });
    let c = bench(|| {
        black_box(csum_u64(black_box(&hdr)));
    });
    assert_eq!(csum_pairs(&hdr), csum_u32(&hdr));
    assert_eq!(csum_pairs(&hdr), csum_u64(&hdr));
    println!();
    println!("ipv4 header checksum (20 bytes), best of {ROUNDS} rounds");
    println!("  pairs (u16 loop) {a:8.2} cyc/call");
    println!("  u32 + swap       {b:8.2} cyc/call");
    println!("  u64 + swap       {c:8.2} cyc/call");
}
