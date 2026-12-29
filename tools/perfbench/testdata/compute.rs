use std::{env, time::Instant};

fn main() {
    let mut x: i64 = env::var("BENCH_SEED").unwrap().parse().unwrap();
    let n: i64 = env::var("BENCH_N").unwrap().parse().unwrap();
    let mut a = [0i64; 4096];
    for (i, v) in a.iter_mut().enumerate() {
        *v = i as i64;
    }
    let start = Instant::now();
    for i in 0..n {
        x = (x * 48271 + i) % 2147483647;
    }
    let mid = Instant::now();
    let scalar = x;
    for i in 0..n {
        let j = (x % 4096) as usize;
        x = (x + a[j] + i) % 2147483647;
        a[j] = x;
    }
    let end = Instant::now();
    println!("{} {} {} {}", scalar, x, (mid-start).as_secs_f64(), (end-mid).as_secs_f64());
}
