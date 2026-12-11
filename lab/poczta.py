# SPDX-License-Identifier: AGPL-3.0-only
"""Laboratoryjny odbiornik SMTP (TYLKO do testów powiadomień w izolowanej sieci gtz-lab-poczta).

Przyjmuje każdą wiadomość bez uwierzytelnienia i bez TLS i wypisuje ją na standardowe wyjście
(`docker logs gtz-lab-poczta`). Niczego nie przekazuje dalej.
"""
import asyncio
import sys


async def obsluga(r: asyncio.StreamReader, w: asyncio.StreamWriter):
    def pisz(t):
        w.write((t + "\r\n").encode())

    pisz("220 gtz-lab-poczta ESMTP laboratorium")
    await w.drain()
    nadawca, odbiorcy = "", []
    while True:
        linia = await r.readline()
        if not linia:
            break
        polecenie = linia.decode("utf-8", "replace").strip()
        gora = polecenie.upper()
        if gora.startswith(("EHLO", "HELO")):
            pisz("250 gtz-lab-poczta")
        elif gora.startswith("MAIL FROM:"):
            nadawca, odbiorcy = polecenie[10:].strip(), []
            pisz("250 OK")
        elif gora.startswith("RCPT TO:"):
            odbiorcy.append(polecenie[8:].strip())
            pisz("250 OK")
        elif gora == "DATA":
            pisz("354 Koniec: <CRLF>.<CRLF>")
            await w.drain()
            tresc = []
            while True:
                l = await r.readline()
                if not l or l in (b".\r\n", b".\n"):
                    break
                tresc.append(l.decode("utf-8", "replace").rstrip("\r\n"))
            print("=== WIADOMOŚĆ od %s do %s\n%s\n=== KONIEC" % (nadawca, ", ".join(odbiorcy), "\n".join(tresc)), flush=True)
            pisz("250 OK przyjęto")
        elif gora == "QUIT":
            pisz("221 Do widzenia")
            await w.drain()
            break
        elif gora in ("RSET", "NOOP"):
            pisz("250 OK")
        else:
            pisz("502 Nieobsługiwane")
        await w.drain()
    w.close()


async def main():
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 2525
    serwer = await asyncio.start_server(obsluga, "0.0.0.0", port)
    print("odbiornik SMTP laboratorium na porcie %d" % port, flush=True)
    async with serwer:
        await serwer.serve_forever()


if __name__ == "__main__":
    asyncio.run(main())
