package main

import (
	"fmt"
	"os"
	"strconv"
	"time"
)

func main() {
	x, err := strconv.ParseInt(os.Getenv("BENCH_SEED"), 10, 64)
	if err != nil {
		panic(err)
	}
	n, err := strconv.ParseInt(os.Getenv("BENCH_N"), 10, 64)
	if err != nil {
		panic(err)
	}
	var a [4096]int64
	for i := range a {
		a[i] = int64(i)
	}
	start := time.Now()
	for i := int64(0); i < n; i++ {
		x = (x*48271 + i) % 2147483647
	}
	mid := time.Now()
	scalar := x
	for i := int64(0); i < n; i++ {
		j := x % 4096
		x = (x + a[j] + i) % 2147483647
		a[j] = x
	}
	end := time.Now()
	fmt.Println(scalar, x, mid.Sub(start).Seconds(), end.Sub(mid).Seconds())
}
