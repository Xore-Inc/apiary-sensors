#!/usr/bin/env python3
"""MQTT replies follow the protocol (#4485).

The receive buffer is read packet by packet, by the MQTT "remaining length",
until it is used up. PUBLISH, SUBSCRIBE and UNSUBSCRIBE are read and
acknowledged here; CONNECT and PINGREQ go to the upstream code, one packet at
a time. A packet a broker does not accept closes the connection. Recorded
topics and messages are cut after 8 KiB and marked " [cut]".
"""

from pathlib import Path

MARKER = "honeypot-stack: MQTT framed replies (#4485)"
TARGET = Path("/opt/dionaea/lib/dionaea/python/dionaea/mqtt/mqtt.py")

OLD_ENTRY = """	def handle_io_in(self, data):
		l=0
"""

NEW_ENTRY = f"""	# --- {MARKER} ---
	def handle_io_in(self, data):
		used = 0
		while used < len(data):
			head = data[used]
			kind, flags = head >> 4, head & 15
			early = not getattr(self, "_connected", False) and kind != 1
			if (
				kind not in (1, 3, 4, 5, 6, 7, 8, 10, 12, 14)
				or (kind != 3 and flags != (2 if kind in (6, 8, 10) else 0))
				or (early and kind not in (3, 8, 10))
			):
				return self._reject(data)
			size, pos = 0, used + 1
			for shift in (0, 7, 14, 21):
				if pos >= len(data):
					return used
				size |= (data[pos] & 0x7f) << shift
				pos += 1
				if not data[pos - 1] & 0x80:
					break
			else:
				return self._reject(data)
			if size > 1048576:
				return self._reject(data)
			if pos + size > len(data):
				return used
			frame, body = data[used:pos + size], data[pos:pos + size]
			if kind in (3, 8, 10):
				done = self._reply(head, body, early)
			elif kind == 1:
				done = not getattr(self, "_connected", False)
				if done:
					self._connected = True
					self._upstream(frame)
			elif kind in (4, 5, 6, 7):
				done = len(body) == 2 and body != bytes(2)
				if done and kind in (5, 6):
					self.send(bytes([0x62 if kind == 5 else 0x70, 2]) + body)
			else:
				done = not body and kind == 12
				if done:
					self._upstream(frame)
			if not done:
				return self._reject(data)
			used = pos + size
		return used

	def _reply(self, head, body, early):
		def take(at):
			end = at + 2 + int.from_bytes(body[at:at + 2], "big")
			if at + 2 > len(body) or end > len(body):
				raise ValueError("short MQTT string")
			return body[at + 2:end], end

		def named(topic, wildcards):
			levels = topic.decode("utf-8", "replace").split("/")
			try:
				topic.decode("utf-8")
			except UnicodeDecodeError:
				return False
			if not topic or 0 in topic:
				return False
			for at, level in enumerate(levels):
				if "#" in level or "+" in level:
					if not wildcards or len(level) != 1:
						return False
					if level == "#" and at != len(levels) - 1:
						return False
			return True

		def cut(value):
			return value if len(value) <= 8192 else value[:8192] + b" [cut]"

		# A request that is refused is still recorded when it can be read.
		try:
			if head >> 4 == 3:
				qos = head >> 1 & 3
				topic, at = take(0)
				mid = body[at:at + 2] if qos else b""
				if qos == 3 or (qos and len(mid) != 2):
					return False
				i = incident("dionaea.modules.python.mqtt.publish")
				i.con = self
				i.publishtopic = cut(topic)
				i.publishmessage = cut(body[at + len(mid):])
				i.report()
				if early or mid == bytes(2) or not named(topic, False):
					return False
				if qos:
					self.send(bytes([0x40 if qos == 1 else 0x50, 2]) + mid)
				return True

			subscribe = head >> 4 == 8
			mid, at, topics, codes = body[:2], 2, [], bytearray()
			while at < len(body):
				topic, at = take(at)
				topics.append(topic)
				if subscribe:
					if at >= len(body) or body[at] > 2:
						return False
					codes.append(body[at])
					at += 1
			if len(mid) != 2 or not topics:
				return False
		except ValueError:
			return False

		i = incident("dionaea.modules.python.mqtt.subscribe")
		i.con = self
		i.subscribemessageid = int.from_bytes(mid, "big")
		i.subscribetopic = cut(topics[0])
		i.report()
		if early or mid == bytes(2) or not all(named(t, True) for t in topics):
			return False

		payload = mid + bytes(codes)
		size, length = len(payload), bytearray()
		while True:
			size, digit = divmod(size, 128)
			length.append(digit | (0x80 if size else 0))
			if not size:
				break
		self.send(bytes([0x90 if subscribe else 0xb0]) + bytes(length) + payload)
		return True

	def _reject(self, data):
		logger.warning("Bad MQTT packet")
		self.close()
		return len(data)
	# --- end {MARKER} ---

	def _upstream(self, data):
		l=0
"""


def apply_patch(target=TARGET):
    """Patch mqtt.py in place. Returns the message describing what happened."""
    text = target.read_text()
    if MARKER in text:
        return f"mqtt_patch: {target} already patched, skipping"
    if text.count(OLD_ENTRY) != 1:
        raise SystemExit("mqtt_patch: expected exactly one handle_io_in, refusing to patch blind")
    text = text.replace(OLD_ENTRY, NEW_ENTRY, 1)
    target.write_text(text)
    return f"mqtt_patch: replies are framed by their real length in {target}"


if __name__ == "__main__":
    print(apply_patch())
