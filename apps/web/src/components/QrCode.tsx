'use client';

/**
 * QR rendering (Plan II §4.2): always dark-on-light with a quiet zone so
 * phone cameras can scan it, generated client-side from the exact text
 * displayed next to it (command incl. flags, authkey, otpauth URL…).
 */
import QRCode from 'qrcode';
import { useEffect, useState } from 'react';

export function QrCode({ text, label, size = 180 }: { text: string; label: string; size?: number }) {
  const [dataUrl, setDataUrl] = useState('');
  useEffect(() => {
    let cancelled = false;
    if (!text) {
      setDataUrl('');
      return;
    }
    QRCode.toDataURL(text, { margin: 2, width: size * 2, color: { dark: '#000000', light: '#ffffff' } })
      .then((url) => {
        if (!cancelled) setDataUrl(url);
      })
      .catch(() => {
        if (!cancelled) setDataUrl('');
      });
    return () => {
      cancelled = true;
    };
  }, [text, size]);
  if (!dataUrl) return null;
  return (
    // biome-ignore lint/performance/noImgElement: generated data-URL QR, next/image cannot optimize it
    <img
      src={dataUrl}
      alt={label}
      width={size}
      height={size}
      className="rounded-lg border border-border-strong bg-white p-1"
    />
  );
}
