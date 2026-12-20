"""Large signed feeds and small ones in one feed process: the load test of the garbage collector.

The first pass of feed.verify makes one document of the whole feed, and the signature of the
root covers all of it. The second pass makes and releases one document for each entity, and
keeps the logos. So the heap is large in one request and almost empty in the next one, also
after a request that stops in the middle. `test-gcverify` of the Dockerfile runs this module
with the runtime of Fil-C that checks the collector.

The result of feed.verify has the SHA-256 of all that the process wrote, made again for each
request. A value that the collector damaged thus gives a different result for the same feed.

FEED_LOAD_ENTITIES is the number of the entities of a large feed.
"""

import base64
import hashlib
import json
import os
import random
import re
import unittest

from harness import Process, check_response
from publication_fixtures import entity, feed, logo_idp, signed
from test_publication_methods import Workspace, feed_params

ENTITIES = int(os.environ.get("FEED_LOAD_ENTITIES", "2000"))
SMALL_ENTITIES = 50
# One entity of LOGO_EVERY has a logo in base64, and one of SKIP_EVERY has a validUntil that is
# not a time, so that the process skips it.
LOGO_EVERY = 3
LOGO_BYTES = 10 * 1024
SKIP_EVERY = 100
# The small feeds after each large one.
SMALL_FEEDS = 5


def skipped_entities(count):
    return len(range(0, count, SKIP_EVERY))


def make_feed(name, count):
    """A signed feed. The same name and number give the same entities."""
    numbers = random.Random(name)
    plain = entity("@ID@")
    skipped = entity("@ID@", attributes=' validUntil="never"')
    with_logo = logo_idp("@ID@", ["@LOGO@"])
    entities = []
    for number in range(count):
        entity_id = f"https://{name}-{number}.example.org/idp"
        if number % SKIP_EVERY == 0:
            text = skipped
        elif number % LOGO_EVERY == 0:
            image = base64.b64encode(numbers.randbytes(LOGO_BYTES)).decode()
            text = with_logo.replace("@LOGO@", "data:image/png;base64," + image)
        else:
            text = plain
        entities.append(text.replace("@ID@", entity_id))
    return signed(feed(entities))


def peak_memory(process):
    """The largest resident memory that the process had, in MB."""
    with open(f"/proc/{process.process.pid}/status") as file:
        return int(re.search(r"VmHWM:\s+(\d+) kB", file.read()).group(1)) // 1024


class FeedLoadTest(unittest.TestCase):
    def start(self, workspace):
        return Process(
            *workspace.feed_options(), entity=False, command=["feed", "jsonrpc"]
        )

    def verify(self, process, name):
        response = process.request("feed.verify", feed_params(name))
        check_response(self, response)
        self.assertIn("result", response, response.get("error"))
        return response["result"]

    def refuse(self, process, name, reason):
        response = process.request("feed.verify", feed_params(name))
        check_response(self, response)
        self.assertIn("error", response)
        self.assertEqual(response["error"]["data"]["reason"], reason)

    def check_bundle(self, workspace, result, count):
        """The number of the descriptors, and each file has the bytes of its name."""
        skipped = skipped_entities(count)
        self.assertEqual(result["skipped_count"], skipped)
        self.assertEqual(result["descriptor_count"], count - skipped)
        folder = os.path.join(workspace.cas, result["out"])
        with open(os.path.join(folder, "descriptors.jsonl"), "rb") as file:
            lines = file.read()
        self.assertEqual(
            hashlib.sha256(lines).hexdigest(), result["descriptors_sha256"]
        )
        hashes = [json.loads(line)["sha256"] for line in lines.splitlines()]
        self.assertEqual(len(hashes), count - skipped)
        for expected in hashes:
            path = os.path.join(folder, "descriptors", expected + ".xml")
            with open(path, "rb") as file:
                self.assertEqual(hashlib.sha256(file.read()).hexdigest(), expected)

    def test_large_feeds_and_small_feeds_in_one_process(self):
        workspace = Workspace()
        large = ["large-a", "large-b"]
        for name in large:
            workspace.write_body(make_feed(name, ENTITIES), name)
        small = [f"small-{number}" for number in range(SMALL_FEEDS)]
        for name in small:
            workspace.write_body(make_feed(name, SMALL_ENTITIES), name)
        with open(os.path.join(workspace.input, "large-a"), "rb") as file:
            body = file.read()
        # A change in the last entity: the process reads the whole feed, and then refuses it.
        last = f"large-a-{ENTITIES - 1}.".encode()
        self.assertEqual(body.count(last), 1)
        workspace.write_body(
            body.replace(last, last.replace(b"-a-", b"-c-")), "changed"
        )
        workspace.write_body(body[: len(body) * 3 // 4], "cut")

        results = {}
        peaks = []
        with self.start(workspace) as process:
            for name in large:
                results[name] = self.verify(process, name)
                self.refuse(process, "changed", "signature")
                self.refuse(process, "cut", "malformed")
                for other in small:
                    result = self.verify(process, other)
                    self.assertEqual(results.setdefault(other, result), result)
                peaks.append(peak_memory(process))
            for name in large:
                self.assertEqual(self.verify(process, name), results[name])
            peaks.append(peak_memory(process))
        print(
            f"feed load: {ENTITIES} entities, {len(body) // 1000000} MB, "
            f"peak memory {peaks} MB"
        )
        # The memory of a large feed is free for the next one. The process has parsed three
        # large feeds at the first peak and eight at the last one, so a leak of them makes it
        # more than two times as large. The peak also changes with the time of a collection.
        self.assertLess(peaks[-1], peaks[0] * 2)

        for name in large:
            self.check_bundle(workspace, results[name], ENTITIES)
        for name in small:
            self.check_bundle(workspace, results[name], SMALL_ENTITIES)

        # A new process with an empty store gives the same result as the process with a history.
        fresh = Workspace()
        fresh.write_body(body, "large-a")
        with self.start(fresh) as process:
            self.assertEqual(self.verify(process, "large-a"), results["large-a"])


if __name__ == "__main__":
    unittest.main()
