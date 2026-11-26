"""CyberGuard detection pack — data-driven threat detection.

The engine (engine.py) is stdlib-only and importable on its own; the adversary
knowledge lives in threats/*.json. See README.md for the file format.

Import the engine directly (`from detections.engine import load_pack`); this
package intentionally does not re-export it, so `python3 -m detections.engine`
runs the self-test without a double-import warning.
"""

