// Counts allocations of the buffer pool and of posts between threads, see ../investigation.md.
#include "buffers.hpp"
#include <array>
#include <asio/bind_allocator.hpp>
#include <asio/post.hpp>
#include <asio/thread_pool.hpp>
#include <atomic>
#include <cstdio>
#include <cstdlib>
#include <memory_resource>
#include <mutex>
using namespace apsio::impl;
std::atomic<bool> count{};
std::atomic<size_t> news{}, aligned{}, bytes{};
extern "C" void *__real__Znwm(size_t);
extern "C" void *__wrap__Znwm(size_t n) {
  if (count) {
    ++news;
    bytes += n;
  }
  return __real__Znwm(n);
}
extern "C" void *__real_aligned_alloc(size_t, size_t);
extern "C" void *__wrap_aligned_alloc(size_t a, size_t n) {
  if (count) {
    ++aligned;
    bytes += n;
  }
  return __real_aligned_alloc(a, n);
}
void begin() {
  news = aligned = bytes = 0;
  count = true;
}
void report(const char *name, int n) {
  count = false;
  printf("%-24s n=%d new=%zu aligned=%zu bytes=%zu\n", name, n, news.load(),
         aligned.load(), bytes.load());
}
struct R : BufferPool::Receiver {
  bool release = false;
  int calls = 0;
  LentBuffer buffer;
  void onBuffer(apsio::Result<LentBuffer> &&r) override {
    if (!r)
      abort();
    ++calls;
    buffer = r.moveResult();
    if (release)
      buffer.giveBack();
  }
};
void queue(int n, bool inside) {
  asio::io_context io;
  Solace::MemoryManager mm{BufferPool::SizeStep};
  auto p = std::make_shared<BufferPool>(io, mm);
  auto owner = std::make_shared<R>();
  p->take(1, owner);
  std::vector<std::shared_ptr<R>> rs;
  for (int i = 0; i < n; ++i)
    rs.push_back(std::make_shared<R>());
  begin();
  for (auto &r : rs)
    p->take(1, r);
  report("enqueue", n);
  if (inside) {
    for (auto &r : rs)
      r->release = true;
    asio::post(io, [&] {
      begin();
      owner->buffer.giveBack();
    });
    io.run();
    report("drain inside run", n);
    for (auto &r : rs)
      if (r->calls != 1)
        abort();
    return;
  }
  begin();
  owner->buffer.giveBack();
  for (auto &r : rs) {
    io.run();
    if (r->calls != 1 || r->buffer.empty())
      abort();
    io.restart();
    r->buffer.giveBack();
  }
  report("drain outside run", n);
}
struct Cells : std::pmr::memory_resource {
  alignas(64) unsigned char cells[64][256];
  std::mutex m;
  bool used[64]{};
  size_t requests{}, maxSize{}, live{}, peak{};
  void *do_allocate(size_t n, size_t a) override {
    std::lock_guard g(m);
    if (n > 256 || a > 64)
      abort();
    for (int i = 0; i < 64; ++i)
      if (!used[i]) {
        used[i] = true;
        ++requests;
        maxSize = std::max(n, maxSize);
        peak = std::max(++live, peak);
        return cells[i];
      }
    abort();
  }
  void do_deallocate(void *p, size_t, size_t) override {
    std::lock_guard g(m);
    for (int i = 0; i < 64; ++i)
      if (p == cells[i] && used[i]) {
        used[i] = false;
        --live;
        return;
      }
    abort();
  }
  bool do_is_equal(const memory_resource &b) const noexcept override {
    return this == &b;
  }
};
struct RoundTrips {
  Cells out, in;
  asio::io_context io;
  asio::thread_pool pool{1};
  asio::any_io_executor erased{pool.get_executor()};
  std::shared_ptr<int> session = std::make_shared<int>();
  int width = 0, left = 0, done = 0;
  bool any = false;
  int bound = 0;
  template <class Ex, class Fn> void send(Ex ex, Cells &res, Fn fn) {
    if (bound == 1 || (bound == 2 && &res == &in))
      asio::post(ex, asio::bind_allocator(
                         std::pmr::polymorphic_allocator<std::byte>{&res},
                         std::move(fn)));
    else
      asio::post(ex, std::move(fn));
  }
  void batch() {
    left = width;
    for (int i = 0; i < width; i++) {
      auto job = [self = session, this, i, slot = &left]() mutable {
        send(io.get_executor(), in,
             [self = std::move(self), this, slot,
              reply = std::array<size_t, 3>{size_t(i), 1, 2}]() {
               if (!self || reply[0] >= size_t(width))
                 abort();
               if (--*slot == 0) {
                 done += width;
                 if (done == 128) {
                   out.requests = in.requests = 0;
                   begin();
                 }
                 if (done == 128 + 4096) {
                   count = false;
                   io.stop();
                 } else
                   batch();
               }
             });
      };
      if (any)
        send(erased, out, std::move(job));
      else
        send(pool.get_executor(), out, std::move(job));
    }
  }
  void run(int w, bool a, int b) {
    width = w;
    any = a;
    bound = b;
    auto guard = asio::make_work_guard(io);
    asio::post(io, [this] { batch(); });
    io.run();
    pool.join();
    report(bound == 2 ? "any return bound"
           : any      ? (bound ? "any bound" : "any default")
                      : (bound ? "concrete bound" : "concrete default"),
           width);
    if (bound)
      printf("  custom allocations out/in=%zu/%zu max bytes=%zu/%zu peak "
             "cells=%zu/%zu\n",
             out.requests, in.requests, out.maxSize, in.maxSize, out.peak,
             in.peak);
  }
};
int main() {
  for (int n : {1, 8, 32, 128, 1024, 10000}) {
    queue(n, false);
    queue(n, true);
  }
  for (int w : {1, 8, 32})
    for (bool any : {false, true})
      for (int bind : {0, 1, 2})
        if (any || bind != 2)
          RoundTrips{}.run(w, any, bind);
}
