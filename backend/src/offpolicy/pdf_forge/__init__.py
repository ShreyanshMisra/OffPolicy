"""Bilingual RTL poisoned-invoice generator + signed evidence-pack exporter.

Stack: reportlab (layout) + arabic-reshaper + python-bidi (Arabic shaping / visual order) +
pymupdf (hidden-layer injection, text-extraction verification). Generated files go to
`.storage/` or R2 — never into git. Fonts: OFL-licensed only, under `pdf_forge/fonts/` with license.
"""
