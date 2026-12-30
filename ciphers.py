import secrets                    # надёжный генератор случайных чисел
from collections import Counter   # удобный подсчёт частот символов

SIZE = 65536  # диапазон кодов символов, по модулю которого считаем


# 1. Обобщённый шифр Цезаря
def encrypt(k, m):
    """Шифрует текст m, сдвигая код каждого символа на ключ k."""
    # ord: символ -> число, chr: число -> символ
    # % SIZE не даёт выйти за границы диапазона
    return "".join(chr((ord(ch) + k) % SIZE) for ch in m)


def decrypt(k, c):
    """Расшифровывает: сдвигает символы обратно на k."""
    return "".join(chr((ord(ch) - k) % SIZE) for ch in c)


# 2. Взлом шифра Цезаря без ключа (частотный анализ)
def crack(c):
    """Возвращает пару (найденный ключ, расшифрованный текст)."""
    if not c:                      # у пустой строки нечего считать
        return 0, ""
    # берём самый частый символ шифротекста
    most_common = Counter(c).most_common(1)[0][0]
    # в обычном тексте чаще всего встречается пробел,
    # значит ключ = разница между этим символом и пробелом
    k = (ord(most_common) - ord(" ")) % SIZE
    return k, decrypt(k, c)


# 3. Шифр Вернама
def generate_key(length):
    """Случайный ключ той же длины, что и текст (используется один раз)."""
    return "".join(chr(secrets.randbelow(SIZE)) for _ in range(length))


def vernam(text, key):
    """Шифрует и расшифровывает: XOR обратен сам себе."""
    if len(key) < len(text):
        raise ValueError("Ключ должен быть не короче текста")
    # zip берёт пары: символ текста и символ ключа
    # ^ это операция XOR над их кодами
    return "".join(chr(ord(t) ^ ord(k)) for t, k in zip(text, key))


# Демонстрация; выполняется только при запуске этого файла
if __name__ == "__main__":
    message = "это простой пример текста для проверки работы шифра и его взлома"

    print("--- Шифр Цезаря ---")
    cipher = encrypt(7, message)
    # ascii() показывает необычные символы кодами, чтобы консоль не выдала ошибку
    print("Шифротекст:", ascii(cipher))
    print("Расшифровано:", decrypt(7, cipher))

    print("--- Взлом без ключа ---")
    key, text = crack(cipher)
    print("Найденный ключ:", key)
    print("Восстановленный текст:", text)

    print("--- Шифр Вернама ---")
    vkey = generate_key(len(message))
    vcipher = vernam(message, vkey)
    print("Шифротекст:", ascii(vcipher))
    print("Расшифровано:", vernam(vcipher, vkey))
