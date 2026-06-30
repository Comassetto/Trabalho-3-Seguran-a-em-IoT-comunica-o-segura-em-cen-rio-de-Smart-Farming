# =============================================================================
# Trabalho 3 - Seguranca em IoT
# Cenario: Smart Farming - Sistema de Irrigacao Inteligente
# Autores: Bruno Comassetto / Leonardo Vieira
# Prof. Charles Neu - UNISC
#
# Este arquivo esta organizado em "celulas" (marcadas com # ====) para rodar
# tambem no Google Colab. Pode rodar tudo de uma vez (python smart_farming_seguro.py)
# ou colar cada bloco em uma celula separada.
#
# Biblioteca usada: cryptography (ja vem no Colab, nao precisa instalar)
#   No Colab, se faltar algo:  !pip install cryptography
# =============================================================================


# =============================================================================
# CELULA 1 - Imports e configuracoes gerais
# =============================================================================
import os
import json
import time
import socket
import random
import hashlib
import threading
import warnings
warnings.filterwarnings("ignore")  # deixa a saida limpa na apresentacao

from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography import x509
from cryptography.x509.oid import NameOID
import datetime

# Endereco e porta do servidor central (gateway)
HOST = "127.0.0.1"
PORT = 65432


# =============================================================================
# CELULA 2 - TAREFA 1: Simulador dos sensores (geracao de dados)
# =============================================================================
# No nosso cenario de irrigacao inteligente temos tres tipos de sensor:
# temperatura do ar, umidade do ar e umidade do solo. Cada leitura vira um
# dicionario simples que depois sera protegido antes de ir para o servidor.

def ler_sensor(tipo):
    if tipo == "temperatura":
        valor = round(random.uniform(18, 35), 2)   # graus Celsius
    elif tipo == "umidade":
        valor = round(random.uniform(40, 90), 2)    # % umidade do ar
    elif tipo == "solo":
        valor = round(random.uniform(10, 80), 2)    # % umidade do solo
    else:
        valor = 0.0

    leitura = {
        "device_id": "sensor_" + tipo + "_01",
        "tipo": tipo,
        "valor": valor,
        "unidade": "C" if tipo == "temperatura" else "%",
        "timestamp": int(time.time())
    }
    return leitura


# =============================================================================
# CELULA 3 - TAREFA 2: Criptografia simetrica (AES + 3 algoritmos)
# =============================================================================
# Implementamos 4 algoritmos simetricos usados em IoT e comparamos eles:
#   1) AES-256-GCM         -> padrao atual, AEAD (cifra + autentica junto)
#   2) ChaCha20-Poly1305   -> rapido em dispositivos sem aceleracao de AES, AEAD
#   3) AES-256-CBC         -> modo classico de bloco, precisa de HMAC para integridade
#   4) 3DES (Triple DES)   -> legado, bem mais lento e fraco (entra como comparacao)

def cifrar_aes_gcm(chave, texto):
    nonce = os.urandom(12)
    aead = AESGCM(chave)
    ct = aead.encrypt(nonce, texto, None)
    return nonce + ct

def decifrar_aes_gcm(chave, dados):
    nonce = dados[:12]
    ct = dados[12:]
    aead = AESGCM(chave)
    return aead.decrypt(nonce, ct, None)


def cifrar_chacha(chave, texto):
    nonce = os.urandom(12)
    aead = ChaCha20Poly1305(chave)
    ct = aead.encrypt(nonce, texto, None)
    return nonce + ct

def decifrar_chacha(chave, dados):
    nonce = dados[:12]
    ct = dados[12:]
    aead = ChaCha20Poly1305(chave)
    return aead.decrypt(nonce, ct, None)


def cifrar_aes_cbc(chave, texto):
    iv = os.urandom(16)
    # padding PKCS7 simples na mao
    falta = 16 - (len(texto) % 16)
    texto = texto + bytes([falta]) * falta
    c = Cipher(algorithms.AES(chave), modes.CBC(iv))
    e = c.encryptor()
    ct = e.update(texto) + e.finalize()
    return iv + ct

def decifrar_aes_cbc(chave, dados):
    iv = dados[:16]
    ct = dados[16:]
    c = Cipher(algorithms.AES(chave), modes.CBC(iv))
    d = c.decryptor()
    texto = d.update(ct) + d.finalize()
    falta = texto[-1]
    return texto[:-falta]


def cifrar_3des(chave, texto):
    iv = os.urandom(8)
    falta = 8 - (len(texto) % 8)
    texto = texto + bytes([falta]) * falta
    c = Cipher(algorithms.TripleDES(chave), modes.CBC(iv))
    e = c.encryptor()
    ct = e.update(texto) + e.finalize()
    return iv + ct

def decifrar_3des(chave, dados):
    iv = dados[:8]
    ct = dados[8:]
    c = Cipher(algorithms.TripleDES(chave), modes.CBC(iv))
    d = c.decryptor()
    texto = d.update(ct) + d.finalize()
    falta = texto[-1]
    return texto[:-falta]


def comparar_algoritmos():
    print("=== TAREFA 2: comparacao dos algoritmos simetricos ===\n")

    # mensagem de exemplo (uma leitura de sensor ja serializada)
    msg = json.dumps(ler_sensor("temperatura")).encode()
    voltas = 2000  # repete varias vezes so para medir o tempo melhor

    # chaves para cada algoritmo
    chave_aes = os.urandom(32)      # 256 bits
    chave_chacha = os.urandom(32)   # 256 bits
    chave_cbc = os.urandom(32)      # 256 bits
    chave_3des = os.urandom(24)     # 192 bits

    testes = [
        ("AES-256-GCM", cifrar_aes_gcm, decifrar_aes_gcm, chave_aes, 256, "AEAD"),
        ("ChaCha20-Poly1305", cifrar_chacha, decifrar_chacha, chave_chacha, 256, "AEAD"),
        ("AES-256-CBC", cifrar_aes_cbc, decifrar_aes_cbc, chave_cbc, 256, "Bloco"),
        ("3DES-CBC", cifrar_3des, decifrar_3des, chave_3des, 168, "Bloco"),
    ]

    print(f"Tamanho do dado original: {len(msg)} bytes\n")
    print(f"{'Algoritmo':<20}{'Chave':<8}{'Tipo':<8}{'Cifrado':<10}{'Overhead':<10}{'Tempo(ms)':<10}")
    print("-" * 66)

    for nome, cifrar, decifrar, chave, bits, tipo in testes:
        t0 = time.perf_counter()
        for _ in range(voltas):
            enc = cifrar(chave, msg)
            dec = decifrar(chave, enc)
        t1 = time.perf_counter()

        assert dec == msg, "falha na verificacao " + nome
        tamanho = len(enc)
        overhead = tamanho - len(msg)
        tempo_ms = (t1 - t0) / voltas * 1000

        print(f"{nome:<20}{str(bits)+'b':<8}{tipo:<8}{str(tamanho)+'B':<10}"
              f"{'+'+str(overhead)+'B':<10}{tempo_ms:<10.4f}")

    print("\nObs: AEAD (GCM e ChaCha20-Poly1305) ja garante integridade junto com a")
    print("cifragem. CBC e 3DES sozinhos so escondem o dado, precisam de hash/HMAC")
    print("para detectar adulteracao. 3DES e o mais lento e fraco -> nao recomendado.\n")


# =============================================================================
# CELULA 4 - TAREFA 3: Funcao Hash (integridade) + login seguro
# =============================================================================
# Usamos SHA-256 para gerar o digest dos pacotes e garantir que nada foi
# alterado no caminho (tampering). Tambem fazemos o login com hash + salt.

def gerar_hash(dados):
    return hashlib.sha256(dados).hexdigest()

def verificar_hash(dados, hash_recebido):
    return gerar_hash(dados) == hash_recebido


# --- Desafio extra: autenticacao login/senha com hash + salt ---
# Em vez de guardar a senha, guardamos salt + sha256(salt + senha).
usuarios = {}

def cadastrar_usuario(login, senha):
    salt = os.urandom(16)
    h = hashlib.sha256(salt + senha.encode()).hexdigest()
    usuarios[login] = {"salt": salt.hex(), "hash": h}

def autenticar(login, senha):
    if login not in usuarios:
        return False
    dado = usuarios[login]
    salt = bytes.fromhex(dado["salt"])
    h = hashlib.sha256(salt + senha.encode()).hexdigest()
    return h == dado["hash"]


# =============================================================================
# CELULA 5 - TAREFA 4: Certificados digitais (X.509 autoassinado)
# =============================================================================
# Cada dispositivo IoT recebe um par de chaves RSA e um certificado digital
# autoassinado, contendo: Device ID, chave publica, periodo de validade e a
# Autoridade Emissora simulada (nossa "AgroCA-Simulada"). Isso da uma identidade
# unica para cada no da rede e ajuda contra Man-in-the-Middle.
#
# Aqui geramos os certificados via codigo (biblioteca cryptography), o que e
# pratico porque integra direto com a assinatura RSA das proximas tarefas.
# A MESMA geracao tambem pode ser feita pela ferramenta de linha de comando
# "pki" do strongSwan (referencia disponibilizada na disciplina) - os comandos
# equivalentes estao no arquivo gerar_certificados_pki.sh que acompanha a entrega.

def criar_dispositivo(device_id):
    # par de chaves RSA-2048
    chave_priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)

    nome = x509.Name([
        x509.NameAttribute(NameOID.COMMON_NAME, device_id),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Smart Farming UNISC"),
    ])
    emissor = x509.Name([
        x509.NameAttribute(NameOID.COMMON_NAME, "AgroCA-Simulada"),
    ])

    cert = (
        x509.CertificateBuilder()
        .subject_name(nome)
        .issuer_name(emissor)
        .public_key(chave_priv.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(datetime.datetime.utcnow())
        .not_valid_after(datetime.datetime.utcnow() + datetime.timedelta(days=365))
        .sign(chave_priv, hashes.SHA256())
    )

    return {"id": device_id, "chave_priv": chave_priv, "cert": cert}


def mostrar_certificado(disp):
    cert = disp["cert"]
    print("Device ID  :", cert.subject.rfc4514_string())
    print("Emissor    :", cert.issuer.rfc4514_string())
    print("Serial     :", cert.serial_number)
    print("Valido de  :", cert.not_valid_before)
    print("Valido ate :", cert.not_valid_after)
    print("Chave pub. :", cert.public_key().key_size, "bits RSA")


# =============================================================================
# CELULA 6 - TAREFA 5: Assinatura digital (RSA)
# =============================================================================
# O dispositivo assina o pacote com a chave privada. O servidor verifica a
# assinatura usando a chave publica que esta dentro do certificado digital.

def assinar(chave_priv, dados):
    return chave_priv.sign(
        dados,
        padding.PSS(mgf=padding.MGF1(hashes.SHA256()),
                    salt_length=padding.PSS.MAX_LENGTH),
        hashes.SHA256()
    )

def verificar_assinatura(cert, dados, assinatura):
    chave_pub = cert.public_key()
    try:
        chave_pub.verify(
            assinatura, dados,
            padding.PSS(mgf=padding.MGF1(hashes.SHA256()),
                        salt_length=padding.PSS.MAX_LENGTH),
            hashes.SHA256()
        )
        return True
    except Exception:
        return False


# =============================================================================
# CELULA 7 - TAREFA 6: Protocolo de comunicacao segura
# =============================================================================
# Juntamos todas as camadas num "envelope seguro". Para cada leitura o
# dispositivo faz:
#   1) serializa a leitura em JSON (texto plano)
#   2) calcula SHA-256 do texto plano  -> integridade
#   3) cifra o texto com AES-256-GCM   -> confidencialidade
#   4) assina o hash com RSA           -> autenticidade / nao-repudio
#   5) monta o envelope e envia
# O servidor faz o caminho inverso e so aceita se TUDO bater.
#
# Aqui o transporte usa sockets TCP (mesma ideia do exemplo do professor).
# No nosso cenario real isso equivale ao publish/subscribe do MQTT (Mosquitto):
# o sensor "publica" o envelope e o gateway central "assina" o topico e valida.

# chave de sessao simetrica compartilhada (na pratica seria trocada via RSA/TLS)
CHAVE_SESSAO = os.urandom(32)

def montar_envelope(disp, leitura):
    texto = json.dumps(leitura).encode()
    h = gerar_hash(texto)                         # integridade
    cifrado = cifrar_aes_gcm(CHAVE_SESSAO, texto) # confidencialidade
    assinatura = assinar(disp["chave_priv"], h.encode())  # autenticidade

    envelope = {
        "device_id": disp["id"],
        "cifrado": cifrado.hex(),
        "hash": h,
        "assinatura": assinatura.hex(),
    }
    return json.dumps(envelope).encode()


def abrir_envelope(envelope_bytes, certificados):
    envelope = json.loads(envelope_bytes.decode())
    device_id = envelope["device_id"]

    # 1) confere se o dispositivo tem certificado conhecido
    if device_id not in certificados:
        return None, "dispositivo desconhecido (sem certificado)"

    cert = certificados[device_id]
    cifrado = bytes.fromhex(envelope["cifrado"])
    assinatura = bytes.fromhex(envelope["assinatura"])
    hash_recebido = envelope["hash"]

    # 2) verifica a assinatura digital (autenticidade)
    if not verificar_assinatura(cert, hash_recebido.encode(), assinatura):
        return None, "assinatura invalida"

    # 3) decifra (confidencialidade)
    try:
        texto = decifrar_aes_gcm(CHAVE_SESSAO, cifrado)
    except Exception:
        return None, "falha ao decifrar"

    # 4) confere a integridade pelo hash
    if not verificar_hash(texto, hash_recebido):
        return None, "hash nao confere (dado adulterado)"

    return json.loads(texto.decode()), "ok"


# =============================================================================
# CELULA 8 - TAREFA 7: Teste, demonstracao e medicao de overhead
# =============================================================================
# Subimos o servidor numa thread, os sensores se conectam e enviam pacotes
# seguros. Mostramos tambem um caso de ataque (pacote adulterado) sendo
# bloqueado, e medimos o overhead das camadas de seguranca.

def servidor(certificados, total_pacotes):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind((HOST, PORT))
        s.listen()
        print("[SERVIDOR] pronto, aguardando conexoes...\n")
        recebidos = 0
        while recebidos < total_pacotes:
            conn, addr = s.accept()
            with conn:
                dados = b""
                while True:
                    parte = conn.recv(4096)
                    if not parte:
                        break
                    dados += parte
                leitura, status = abrir_envelope(dados, certificados)
                if status == "ok":
                    print(f"[SERVIDOR] OK  {leitura['tipo']:<12} "
                          f"{leitura['valor']} {leitura['unidade']}")
                else:
                    print(f"[SERVIDOR] >>> PACOTE REJEITADO: {status}")
                recebidos += 1


def enviar(envelope_bytes):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.connect((HOST, PORT))
        s.sendall(envelope_bytes)


def demonstracao():
    print("=== TAREFA 4/5: criando dispositivos e certificados ===\n")
    dispositivos = {
        "temperatura": criar_dispositivo("sensor_temperatura_01"),
        "umidade": criar_dispositivo("sensor_umidade_01"),
        "solo": criar_dispositivo("sensor_solo_01"),
    }
    # servidor guarda os certificados (chave publica) de cada dispositivo
    certificados = {d["id"]: d["cert"] for d in dispositivos.values()}

    mostrar_certificado(dispositivos["temperatura"])
    print()

    print("=== TAREFA 3 (extra): teste de login seguro ===")
    cadastrar_usuario("admin", "fazenda123")
    print("Login correto :", autenticar("admin", "fazenda123"))
    print("Login errado  :", autenticar("admin", "senha_errada"))
    print()

    # quantos pacotes serao enviados no total (3 normais + 1 ataque)
    total = 4
    t = threading.Thread(target=servidor, args=(certificados, total))
    t.start()
    time.sleep(0.5)

    print("=== TAREFA 6/7: enviando pacotes seguros ===\n")
    for tipo, disp in dispositivos.items():
        leitura = ler_sensor(tipo)
        envelope = montar_envelope(disp, leitura)
        print(f"[{disp['id']}] enviando ({len(envelope)} bytes no fio)")
        enviar(envelope)
        time.sleep(0.3)

    # --- Simulacao de ataque Man-in-the-Middle: alterar o pacote no caminho ---
    print("\n[ATAQUE] simulando adulteracao de um pacote (MitM)...")
    disp = dispositivos["temperatura"]
    leitura = ler_sensor("temperatura")
    envelope = montar_envelope(disp, leitura)
    env = json.loads(envelope.decode())
    # o atacante troca alguns bytes do conteudo cifrado
    adulterado = list(env["cifrado"])
    adulterado[20] = "0" if adulterado[20] != "0" else "1"
    env["cifrado"] = "".join(adulterado)
    enviar(json.dumps(env).encode())
    time.sleep(0.3)

    t.join()

    # --- medicao do overhead das camadas ---
    print("\n=== Overhead das camadas de seguranca ===")
    leitura = ler_sensor("temperatura")
    texto = json.dumps(leitura).encode()
    envelope = montar_envelope(dispositivos["temperatura"], leitura)
    print(f"Leitura original (JSON) : {len(texto)} bytes")
    print(f"Envelope seguro completo: {len(envelope)} bytes")
    print(f"Overhead total          : +{len(envelope) - len(texto)} bytes "
          f"({len(envelope)/len(texto):.1f}x maior)")
    print("O aumento vem do nonce, do hash SHA-256, da assinatura RSA e do hex.")


# =============================================================================
# CELULA 9 - Executar tudo
# =============================================================================
if __name__ == "__main__":
    comparar_algoritmos()
    demonstracao()
