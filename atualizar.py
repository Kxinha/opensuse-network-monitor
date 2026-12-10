#!/usr/bin/env python3
"""Procura e instala uma versão nova do Network Monitor.

  atualizar.py ultima            escreve o número da última versão publicada
  atualizar.py instalar 1.2.0    baixa, confere o SHA256 e instala na pasta

O monitor roda como root, mas quem roda este arquivo é o dono da pasta
(runuser): baixar e gravar arquivos não precisa de mais do que isso. Numa
pasta clonada com git, é um git pull. Só usa a biblioteca padrão.
"""
import hashlib
import os
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import urllib.request

PASTA = os.path.dirname(os.path.abspath(__file__))
PAGINA = os.environ.get(
    "MONITOR_REDE_PAGINA",
    "https://github.com/Kxinha/opensuse-network-monitor/releases")
NOME = "opensuse-network-monitor"


def abrir(url, metodo="GET"):
    return urllib.request.urlopen(urllib.request.Request(
        url, headers={"User-Agent": NOME}, method=metodo), timeout=30)


def ultima():
    with abrir(f"{PAGINA}/latest", "HEAD") as r:
        achado = re.search(r"/tag/v?(\d+(?:\.\d+)*)$", r.url)
    if not achado:
        raise RuntimeError("nenhuma versão publicada / no release found")
    return achado.group(1)


def pelo_git():
    r = subprocess.run(
        ["git", "-C", PASTA, "-c", "core.fileMode=false", "pull", "--ff-only"],
        stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT, text=True, errors="replace",
        env={**os.environ, "GIT_TERMINAL_PROMPT": "0"})
    if r.returncode:
        raise RuntimeError("git pull:\n" + r.stdout.strip()[-600:])


def pelo_arquivo(versao):
    base, arquivo = f"{PAGINA}/download/v{versao}", f"{NOME}-{versao}.tar.gz"
    with abrir(f"{base}/SHA256SUMS") as r:
        somas = {p[1].lstrip("*"): p[0] for linha in
                 r.read(65536).decode("utf-8", "replace").splitlines()
                 if len(p := linha.split()) == 2}
    with abrir(f"{base}/{arquivo}") as r:
        dados = r.read(32 * 1024 * 1024)
    if hashlib.sha256(dados).hexdigest() != somas.get(arquivo):
        raise RuntimeError("o SHA256 não confere, nada foi instalado / "
                           "wrong SHA256, nothing was installed")
    tmp = tempfile.mkdtemp(prefix="network-monitor-")
    try:
        local = os.path.join(tmp, arquivo)
        with open(local, "wb") as f:
            f.write(dados)
        novo = os.path.join(tmp, "novo")
        with tarfile.open(local) as tar:
            tar.extractall(novo, filter="data")
        raiz = os.path.join(novo, f"{NOME}-{versao}")
        for onde, _pastas, nomes in os.walk(raiz):
            destino = os.path.join(PASTA, os.path.relpath(onde, raiz))
            os.makedirs(destino, exist_ok=True)
            for nome in nomes:
                alvo = os.path.join(destino, nome)
                shutil.copy2(os.path.join(onde, nome), alvo + ".novo")
                if os.path.exists(alvo):        # o +x de quem instalou fica
                    os.chmod(alvo + ".novo", os.stat(alvo).st_mode & 0o777)
                os.replace(alvo + ".novo", alvo)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def main(args):
    try:
        if args[:1] == ["ultima"]:
            print(ultima())
        elif args[:1] == ["instalar"] and re.fullmatch(r"[\d.]+", args[1]):
            if os.path.isdir(os.path.join(PASTA, ".git")):
                pelo_git()
            else:
                pelo_arquivo(args[1])
        else:
            return 2
    except Exception as e:
        print(e)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
