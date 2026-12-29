"""Resample the approved master into Windows icon layers; no artwork redesign.

Requires Pillow on the asset-preparation machine only. The master is deliberately
outside the WPF resource glob so the full-resolution reference is not shipped.
"""
from pathlib import Path
from PIL import Image

ROOT = Path(__file__).resolve().parent
SIZES = (16, 20, 24, 32, 40, 48, 64, 128, 256)
with Image.open(ROOT / 'master' / 'PEB.png') as master:
    master.load()
    if master.size != (1024, 1024):
        raise ValueError('Inspect a changed master before regenerating assets')
    rgba = master.convert('RGBA')
    rgba.save(ROOT / 'PEB.ico', format='ICO', sizes=[(size, size) for size in SIZES])
    rgba.resize((256, 256), Image.Resampling.LANCZOS).save(ROOT / 'PEB-256.png', optimize=True)
with Image.open(ROOT / 'PEB.ico') as icon:
    if icon.ico.sizes() != {(size, size) for size in SIZES}:
        raise ValueError('ICO layers differ from the required sizes')
