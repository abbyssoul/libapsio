#!/usr/bin/env python3
"""What Linux does with requests that wait: see run.sh, which runs this as root in a virtual machine.

usage: waits.py <path of device-9p> [name of a test]...
"""
import os
import signal
import subprocess
import sys
import time
import unittest

SERVER = sys.argv.pop(1)
MOUNT = "/run/device-mount"
SOCKET = "/run/device.sock"
DEVICE = MOUNT + "/device"
EVENTS = "/sys/kernel/tracing"
SOON = 1.0  # What a program that was killed may take
LONG = 2.0  # Long enough to say that something does not happen

READ = "import os; f = os.open('%s', os.O_RDONLY%s); print(os.read(f, %d), flush=True)"
SYNC = "import os; f = os.open('%s', os.O_WRONLY); os.write(f, b'x'); os.fsync(f); print('done', flush=True)" % DEVICE
KINDS = ((64, ""), (4096, ""), (131072, ""), (4096, " | os.O_NONBLOCK"), (4096, " | os.O_DIRECT"))
HANDLED = "import signal; signal.signal(signal.SIGINT, lambda *_: print('handled', flush=True)); "


def report(text):
    print("    " + text, flush=True)


def reader(size=8, flags=""):
    return READ % (DEVICE, flags, size)


class Machine(unittest.TestCase):
    mode = "waits"

    def setUp(self):
        self.programs = []
        self.server = subprocess.Popen([SERVER, "unix:" + SOCKET, self.mode], stdin=subprocess.PIPE,
                                       stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
        self.assertEqual("listening\n", self.server.stdout.readline())
        os.makedirs(MOUNT, exist_ok=True)
        subprocess.run(["mount", "-i", "-t", "9p", SOCKET, MOUNT, "-o",
                        "trans=unix,version=9p2000.L,uname=root,access=any,cache=none"], check=True)
        self.forget()

    def tearDown(self):
        # The server first: whatever still waits gets an error then
        self.server.kill()
        self.server.wait()
        for program in self.programs:
            program.kill()
            program.communicate()
        self.server.stdin.close()
        self.server.stdout.close()
        subprocess.run(["umount", MOUNT], check=True, timeout=10)
        if os.path.exists(SOCKET):
            os.unlink(SOCKET)

    def tell(self, line):
        """@return How many requests wait afterwards."""
        self.server.stdin.write(line + "\n")
        self.server.stdin.flush()
        return int(self.server.stdout.readline())

    def start(self, code):
        program = subprocess.Popen([sys.executable, "-c", code], stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                   text=True)
        self.programs.append(program)
        return program

    def until_waiting(self, count):
        end = time.monotonic() + 5
        while self.tell("waiting") != count:
            self.assertLess(time.monotonic(), end, "%d wait" % self.tell("waiting"))
            time.sleep(0.005)

    def start_waiting(self, code):
        program = self.start(code)
        if self.mode == "waits":
            self.until_waiting(1)
        time.sleep(0.3)
        self.assertIsNone(program.poll())
        return program

    def time_to_end(self, program, number, limit=LONG):
        """@return Seconds until it is gone, or None."""
        begin = time.monotonic()
        program.send_signal(number)
        try:
            program.wait(limit)
        except subprocess.TimeoutExpired:
            return None
        return time.monotonic() - begin

    @staticmethod
    def sent(kind):
        """@return How many requests of this kind the kernel has sent since the last call of forget."""
        with open(EVENTS + "/trace") as trace:
            return sum("9p_client_req" in line and " request %s tag" % kind in line for line in trace)

    @staticmethod
    def forget():
        with open(EVENTS + "/trace", "w"):
            pass

    def output(self, program):
        return program.communicate(timeout=5)[0]


class Waits(Machine):
    def ends(self, code, number):
        program = self.start_waiting(code)
        taken = self.time_to_end(program, number)
        self.assertIsNotNone(taken, "still there after %s s" % LONG)
        report("gone after %.1f ms, %d Tflush" % (taken * 1000, self.sent("P9_TFLUSH")))
        self.assertLess(taken, SOON)
        self.assertEqual(-number, program.returncode)
        self.assertEqual(1, self.sent("P9_TFLUSH"))
        self.until_waiting(0)

    def test_killed_in_read(self):
        self.ends(reader(), signal.SIGKILL)
        # What arrives now is for others
        self.tell("arrive 1234567")
        self.assertEqual("b'1234567\\n'\n", self.output(self.start(reader())))

    def test_killed_in_fsync(self):
        self.ends(SYNC, signal.SIGKILL)

    def test_interrupted_in_read(self):
        self.ends("import signal; signal.signal(signal.SIGINT, signal.SIG_DFL); " + reader(), signal.SIGINT)

    def test_terminated_in_fsync(self):
        self.ends(SYNC, signal.SIGTERM)

    def test_handled_signal_waits_for_the_answer(self):
        program = self.start_waiting(HANDLED + reader())
        self.assertIsNone(self.time_to_end(program, signal.SIGINT))
        self.assertEqual(0, self.sent("P9_TFLUSH"))
        self.assertEqual(1, self.tell("waiting"))
        self.tell("arrive 1234567")
        self.assertEqual("handled\nb'1234567\\n'\n", self.output(program))

    def test_handled_signal_can_still_be_killed(self):
        program = self.start_waiting(HANDLED + reader())
        self.assertIsNone(self.time_to_end(program, signal.SIGINT))
        self.assertLess(self.time_to_end(program, signal.SIGKILL), SOON)
        self.until_waiting(0)

    def test_fsync_ends_when_done(self):
        program = self.start_waiting(SYNC)
        self.tell("complete 1")
        self.assertEqual("done\n", self.output(program))

    def test_others_go_on(self):
        for _ in range(20):
            self.start(reader())
        self.until_waiting(20)
        begin = time.monotonic()
        subprocess.run(["cat", MOUNT + "/plain"], check=True, timeout=5)
        report("another file was read in %.0f ms beside 20 that wait" % ((time.monotonic() - begin) * 1000))
        begin = time.monotonic()
        for program in self.programs:
            program.kill()
        for program in self.programs:
            program.wait(5)
        taken = time.monotonic() - begin
        report("all 20 gone after %.0f ms" % (taken * 1000))
        self.assertLess(taken, SOON)
        self.until_waiting(0)

    def test_device_is_removed(self):
        program = self.start_waiting(SYNC)
        self.tell("remove")
        self.assertIn("No such device", self.output(program))

    def test_server_ends(self):
        program = self.start_waiting(reader())
        begin = time.monotonic()
        self.server.terminate()
        self.assertEqual("ended\n", self.server.stdout.readline())
        self.server.wait(5)
        text = self.output(program)
        report("server and program gone after %.0f ms: %s" % ((time.monotonic() - begin) * 1000,
                                                              text.splitlines()[-1]))
        self.assertLess(time.monotonic() - begin, SOON)

    def test_short_event_is_not_delivered(self):
        """Linux asks for the rest before the program gets anything, so what it has already is lost with the program."""
        for size, flags in KINDS:
            self.forget()
            program = self.start_waiting(reader(size, flags))
            self.assertEqual(1, self.sent("P9_TREAD"))
            self.tell("arrive event")
            with self.assertRaises(subprocess.TimeoutExpired):
                program.communicate(timeout=0.5)
            self.assertEqual(1, self.tell("waiting"))
            self.assertEqual(2, self.sent("P9_TREAD"))
            self.assertIsNotNone(self.time_to_end(program, signal.SIGKILL))
            self.until_waiting(0)


class Records(Machine):
    """With a driver that ends the file once after each short answer."""
    mode = "records"

    def test_short_event(self):
        for size, flags in KINDS:
            program = self.start_waiting(reader(size, flags))
            self.tell("arrive event")
            self.assertEqual("b'event\\n'\n", self.output(program))

    def test_events_one_after_another(self):
        """Also with one that is as long as what was asked for, after which Linux does not ask again."""
        program = self.start_waiting("import os; f = os.open('%s', os.O_RDONLY)\n"
                                     "for _ in range(4): print(os.read(f, 8), flush=True)" % DEVICE)
        for event in ("one", "1234567", "three", "four"):
            self.until_waiting(1)
            self.tell("arrive " + event)
            self.assertEqual("b'%s\\n'\n" % event, program.stdout.readline())
        program.wait(5)

    def test_killed_in_read(self):
        program = self.start_waiting(reader(64))
        self.assertLess(self.time_to_end(program, signal.SIGKILL), SOON)
        self.until_waiting(0)
        self.tell("arrive event")
        self.assertEqual("b'event\\n'\n", self.output(self.start(reader(64))))


class Threads(Machine):
    """The same with a driver that waits on threads, for comparison."""
    mode = "threads"

    def stays(self, code, answer):
        program = self.start_waiting(code)
        self.assertIsNone(self.time_to_end(program, signal.SIGKILL))
        report("killed, and still there after %.0f s, %d Tflush" % (LONG, self.sent("P9_TFLUSH")))
        self.tell(answer)
        program.wait(5)

    def test_killed_in_read(self):
        self.stays(reader(), "arrive 1234567")

    def test_killed_in_fsync(self):
        self.stays(SYNC, "complete 1")


if __name__ == "__main__":
    if not os.path.isdir(EVENTS + "/events"):
        subprocess.run(["mount", "-t", "tracefs", "tracefs", EVENTS], check=True)
    with open(EVENTS + "/events/9p/enable", "w") as enable:
        enable.write("1")
    unittest.main(verbosity=2)
