#include <windows.h>
#include <wincrypt.h>
#pragma comment(lib, "Advapi32.lib")
#pragma comment(lib, "Crypt32.lib")

#include <iostream>
#include <fstream>
#include <sstream>
#include <string>
#include <vector>
#include <cctype>
#include <limits>

// ----------------------------
// Параметры AES-256-CBC
// ----------------------------

const BYTE AES_KEY[32] = {
    0x01,0x02,0x03,0x04,0x05,0x06,0x07,0x08,
    0x09,0x0A,0x0B,0x0C,0x0D,0x0E,0x0F,0x10,
    0x11,0x12,0x13,0x14,0x15,0x16,0x17,0x18,
    0x19,0x1A,0x1B,0x1C,0x1D,0x1E,0x1F,0x20
};

const BYTE AES_IV[16] = {
    0xAA,0xBB,0xCC,0xDD,0xEE,0xFF,0x00,0x11,
    0x22,0x33,0x44,0x55,0x66,0x77,0x88,0x99
};

// ----------------------------
// Структура одной записи
// ----------------------------
struct Record
{
    std::string storedHash;   // Хеш из файла (SHA-256 в base64)
    std::string bookTitle;    // Название книги
    std::string dateTime;     // Дата и время ISO 8601
    std::string ticketNumber; // Номер билета (8 цифр)
    bool valid = true;        // Флаг целостности
};

// ----------------------------
// Base64 через CryptBinaryToStringA
// ----------------------------
std::string base64Encode(const BYTE* data, DWORD len)
{
    DWORD outLen = 0;
    if (!CryptBinaryToStringA(
        data,
        len,
        CRYPT_STRING_BASE64 | CRYPT_STRING_NOCRLF,
        NULL,
        &outLen))
    {
        std::cerr << "CryptBinaryToStringA(size) failed: " << GetLastError() << std::endl;
        return {};
    }

    std::vector<char> buffer(outLen);
    if (!CryptBinaryToStringA(
        data,
        len,
        CRYPT_STRING_BASE64 | CRYPT_STRING_NOCRLF,
        buffer.data(),
        &outLen))
    {
        std::cerr << "CryptBinaryToStringA(data) failed: " << GetLastError() << std::endl;
        return {};
    }

    return std::string(buffer.data());
}

// ----------------------------
// SHA-256 (CryptoAPI) + base64
// ----------------------------
std::string sha256Base64(const std::string& input)
{
    HCRYPTPROV hProv = 0;
    HCRYPTHASH hHash = 0;

    if (!CryptAcquireContextA(
        &hProv,
        NULL,
        NULL,
        PROV_RSA_AES,
        CRYPT_VERIFYCONTEXT))
    {
        std::cerr << "CryptAcquireContext failed: " << GetLastError() << std::endl;
        return {};
    }

    if (!CryptCreateHash(
        hProv,
        CALG_SHA_256,
        0,
        0,
        &hHash))
    {
        std::cerr << "CryptCreateHash failed: " << GetLastError() << std::endl;
        CryptReleaseContext(hProv, 0);
        return {};
    }

    if (!CryptHashData(
        hHash,
        reinterpret_cast<const BYTE*>(input.data()),
        static_cast<DWORD>(input.size()),
        0))
    {
        std::cerr << "CryptHashData failed: " << GetLastError() << std::endl;
        CryptDestroyHash(hHash);
        CryptReleaseContext(hProv, 0);
        return {};
    }

    DWORD hashLen = 0;
    DWORD paramLen = sizeof(DWORD);
    if (!CryptGetHashParam(
        hHash,
        HP_HASHSIZE,
        reinterpret_cast<BYTE*>(&hashLen),
        &paramLen,
        0))
    {
        std::cerr << "CryptGetHashParam(HP_HASHSIZE) failed: " << GetLastError() << std::endl;
        CryptDestroyHash(hHash);
        CryptReleaseContext(hProv, 0);
        return {};
    }

    std::vector<BYTE> hash(hashLen);
    if (!CryptGetHashParam(
        hHash,
        HP_HASHVAL,
        hash.data(),
        &hashLen,
        0))
    {
        std::cerr << "CryptGetHashParam(HP_HASHVAL) failed: " << GetLastError() << std::endl;
        CryptDestroyHash(hHash);
        CryptReleaseContext(hProv, 0);
        return {};
    }

    CryptDestroyHash(hHash);
    CryptReleaseContext(hProv, 0);

    return base64Encode(hash.data(), hashLen);
}

// ----------------------------
// Хеш записи: title + date + ticket + prevHash
// ----------------------------
std::string computeRecordHash(const Record& rec, const std::string& prevHash)
{
    std::string toHash = rec.bookTitle + rec.dateTime + rec.ticketNumber + prevHash;
    return sha256Base64(toHash);
}

// ----------------------------
// Чтение записей из текстового потока (4 строки на запись)
// ----------------------------
bool loadRecordsFromStream(std::istream& in, std::vector<Record>& outRecords)
{
    outRecords.clear();

    auto trimCR = [](std::string& s)
        {
            if (!s.empty() && s.back() == '\r')
                s.pop_back();
        };

    bool firstLine = true;

    while (true)
    {
        Record rec;
        if (!std::getline(in, rec.storedHash))
            break;
        if (!std::getline(in, rec.bookTitle))
            break;
        if (!std::getline(in, rec.dateTime))
            break;
        if (!std::getline(in, rec.ticketNumber))
            break;

        trimCR(rec.storedHash);
        trimCR(rec.bookTitle);
        trimCR(rec.dateTime);
        trimCR(rec.ticketNumber);

        // На случай BOM на первой строке (если файл когда-то был с BOM)
        if (firstLine &&
            rec.storedHash.size() >= 3 &&
            (unsigned char)rec.storedHash[0] == 0xEF &&
            (unsigned char)rec.storedHash[1] == 0xBB &&
            (unsigned char)rec.storedHash[2] == 0xBF)
        {
            rec.storedHash.erase(0, 3);
        }

        firstLine = false;

        outRecords.push_back(rec);
    }

    return true;
}

// ----------------------------
// Проверка цепочки целостности
// ----------------------------
void verifyRecords(std::vector<Record>& records)
{
    const std::string GENESIS = "GENESIS";
    std::string prevHash = GENESIS;
    bool chainBroken = false;

    for (size_t i = 0; i < records.size(); ++i)
    {
        Record& rec = records[i];

        std::string computed = computeRecordHash(rec, prevHash);

        if (!chainBroken && computed != rec.storedHash)
        {
            chainBroken = true;
        }

        rec.valid = !chainBroken;

        prevHash = rec.storedHash;
    }
}

// ----------------------------
// Вывод записей
// ----------------------------
void printRecords(const std::vector<Record>& records)
{
    std::cout << "=========================================\n";
    std::cout << "   СПИСОК ТРАНЗАКЦИЙ (БИБЛИОТЕКА)\n";
    std::cout << "=========================================\n\n";

    for (size_t i = 0; i < records.size(); ++i)
    {
        const Record& rec = records[i];
        std::cout << "Запись #" << (i + 1) << ":\n";

        if (rec.valid)
            std::cout << "  [OK] Цепочка целостна\n";
        else
            std::cout << "  [!!! BROKEN !!!] Цепочка повреждена\n";

        std::cout << "  Хеш:        " << rec.storedHash << "\n";
        std::cout << "  Книга:      " << rec.bookTitle << "\n";
        std::cout << "  Дата/время: " << rec.dateTime << "\n";
        std::cout << "  Билет:      " << rec.ticketNumber << "\n";

        std::cout << "-----------------------------------------\n";
    }
}

// ----------------------------
// HEX -> bytes
// ----------------------------
bool hexStringToBytes(const std::string& hex, std::vector<BYTE>& out)
{
    out.clear();
    std::string clean;
    clean.reserve(hex.size());
    for (char c : hex)
    {
        if (!std::isspace(static_cast<unsigned char>(c)))
            clean.push_back(c);
    }

    if (clean.size() % 2 != 0)
    {
        std::cerr << "HEX длина нечетная\n";
        return false;
    }

    auto hexVal = [](char c) -> int
        {
            if (c >= '0' && c <= '9') return c - '0';
            if (c >= 'A' && c <= 'F') return c - 'A' + 10;
            if (c >= 'a' && c <= 'f') return c - 'a' + 10;
            return -1;
        };

    for (size_t i = 0; i < clean.size(); i += 2)
    {
        int hi = hexVal(clean[i]);
        int lo = hexVal(clean[i + 1]);
        if (hi < 0 || lo < 0)
        {
            std::cerr << "Неверный HEX символ\n";
            return false;
        }
        BYTE b = static_cast<BYTE>((hi << 4) | lo);
        out.push_back(b);
    }

    return true;
}

// ----------------------------
// AES-256-CBC decrypt (CryptoAPI) для буфера
// ----------------------------
bool aes256CbcDecrypt(const std::vector<BYTE>& cipher, std::vector<BYTE>& plain)
{
    plain.clear();

    HCRYPTPROV hProv = 0;
    HCRYPTKEY hKey = 0;

    if (!CryptAcquireContextA(
        &hProv,
        NULL,
        NULL,
        PROV_RSA_AES,
        CRYPT_VERIFYCONTEXT))
    {
        std::cerr << "CryptAcquireContext (AES decrypt) failed: " << GetLastError() << std::endl;
        return false;
    }

    struct {
        BLOBHEADER hdr;
        DWORD      dwKeySize;
        BYTE       rgbKeyData[32];
    } keyBlob;

    keyBlob.hdr.bType = PLAINTEXTKEYBLOB;
    keyBlob.hdr.bVersion = CUR_BLOB_VERSION;
    keyBlob.hdr.reserved = 0;
    keyBlob.hdr.aiKeyAlg = CALG_AES_256;
    keyBlob.dwKeySize = 32;
    memcpy(keyBlob.rgbKeyData, AES_KEY, 32);

    if (!CryptImportKey(
        hProv,
        reinterpret_cast<BYTE*>(&keyBlob),
        sizeof(keyBlob),
        0,
        0,
        &hKey))
    {
        std::cerr << "CryptImportKey (decrypt) failed: " << GetLastError() << std::endl;
        CryptReleaseContext(hProv, 0);
        return false;
    }

    if (!CryptSetKeyParam(
        hKey,
        KP_IV,
        AES_IV,
        0))
    {
        std::cerr << "CryptSetKeyParam(KP_IV decrypt) failed: " << GetLastError() << std::endl;
        CryptDestroyKey(hKey);
        CryptReleaseContext(hProv, 0);
        return false;
    }

    std::vector<BYTE> buf = cipher;
    DWORD bufLen = static_cast<DWORD>(buf.size());

    if (!CryptDecrypt(
        hKey,
        0,
        TRUE,
        0,
        buf.data(),
        &bufLen))
    {
        std::cerr << "CryptDecrypt failed: " << GetLastError() << std::endl;
        CryptDestroyKey(hKey);
        CryptReleaseContext(hProv, 0);
        return false;
    }

    buf.resize(bufLen);
    plain.swap(buf);

    CryptDestroyKey(hKey);
    CryptReleaseContext(hProv, 0);
    return true;
}

// ----------------------------
// AES-256-CBC encrypt (CryptoAPI) для буфера
// ----------------------------
bool aes256CbcEncrypt(const std::vector<BYTE>& plain, std::vector<BYTE>& cipher)
{
    cipher.clear();

    HCRYPTPROV hProv = 0;
    HCRYPTKEY hKey = 0;

    if (!CryptAcquireContextA(
        &hProv,
        NULL,
        NULL,
        PROV_RSA_AES,
        CRYPT_VERIFYCONTEXT))
    {
        std::cerr << "CryptAcquireContext (AES encrypt) failed: " << GetLastError() << std::endl;
        return false;
    }

    struct {
        BLOBHEADER hdr;
        DWORD      dwKeySize;
        BYTE       rgbKeyData[32];
    } keyBlob;

    keyBlob.hdr.bType = PLAINTEXTKEYBLOB;
    keyBlob.hdr.bVersion = CUR_BLOB_VERSION;
    keyBlob.hdr.reserved = 0;
    keyBlob.hdr.aiKeyAlg = CALG_AES_256;
    keyBlob.dwKeySize = 32;
    memcpy(keyBlob.rgbKeyData, AES_KEY, 32);

    if (!CryptImportKey(
        hProv,
        reinterpret_cast<BYTE*>(&keyBlob),
        sizeof(keyBlob),
        0,
        0,
        &hKey))
    {
        std::cerr << "CryptImportKey (encrypt) failed: " << GetLastError() << std::endl;
        CryptReleaseContext(hProv, 0);
        return false;
    }

    if (!CryptSetKeyParam(
        hKey,
        KP_IV,
        AES_IV,
        0))
    {
        std::cerr << "CryptSetKeyParam(KP_IV encrypt) failed: " << GetLastError() << std::endl;
        CryptDestroyKey(hKey);
        CryptReleaseContext(hProv, 0);
        return false;
    }

    DWORD bufLen = static_cast<DWORD>(plain.size());
    DWORD blockSize = 16;
    DWORD paddedSize = bufLen + blockSize;

    std::vector<BYTE> buf(paddedSize);
    memcpy(buf.data(), plain.data(), bufLen);

    if (!CryptEncrypt(
        hKey,
        0,
        TRUE,
        0,
        buf.data(),
        &bufLen,
        paddedSize))
    {
        std::cerr << "CryptEncrypt failed: " << GetLastError() << std::endl;
        CryptDestroyKey(hKey);
        CryptReleaseContext(hProv, 0);
        return false;
    }

    buf.resize(bufLen);
    cipher.swap(buf);

    CryptDestroyKey(hKey);
    CryptReleaseContext(hProv, 0);
    return true;
}

// ----------------------------
// Загрузка записей напрямую из .enc (без plain на диске)
// ----------------------------
bool loadRecordsFromEncFile(const std::string& encFilename, std::vector<Record>& outRecords)
{
    std::ifstream in(encFilename, std::ios::binary);
    if (!in.is_open())
    {
        std::cerr << "Не удалось открыть зашифрованный файл: " << encFilename << std::endl;
        return false;
    }

    std::stringstream ss;
    ss << in.rdbuf();
    std::string hexCipher = ss.str();
    in.close();

    std::vector<BYTE> cipherBytes;
    if (!hexStringToBytes(hexCipher, cipherBytes))
    {
        std::cerr << "Ошибка преобразования HEX в байты\n";
        return false;
    }

    std::vector<BYTE> plainBytes;
    if (!aes256CbcDecrypt(cipherBytes, plainBytes))
    {
        std::cerr << "Ошибка AES-расшифровки\n";
        return false;
    }

    std::string plain(
        reinterpret_cast<const char*>(plainBytes.data()),
        plainBytes.size());

    std::istringstream iss(plain);
    return loadRecordsFromStream(iss, outRecords);
}

// ----------------------------
// Сериализация записей и сохранение сразу в .enc
// ----------------------------
bool saveRecordsToEncFile(const std::string& encFilename, const std::vector<Record>& records)
{
    // 1. сериализуем в текст (plain)
    std::ostringstream oss;
    for (size_t i = 0; i < records.size(); ++i)
    {
        const Record& rec = records[i];
        oss << rec.storedHash << "\n";
        oss << rec.bookTitle << "\n";
        oss << rec.dateTime << "\n";
        oss << rec.ticketNumber;
        if (i + 1 < records.size())
            oss << "\n";
    }

    std::string plainStr = oss.str();
    std::vector<BYTE> plainBytes(plainStr.begin(), plainStr.end());

    // 2. шифруем AES-256-CBC
    std::vector<BYTE> cipherBytes;
    if (!aes256CbcEncrypt(plainBytes, cipherBytes))
    {
        std::cerr << "Ошибка AES-шифрования\n";
        return false;
    }

    // 3. пишем HEX в .enc
    std::ofstream out(encFilename, std::ios::binary);
    if (!out.is_open())
    {
        std::cerr << "Не удалось открыть ENC для записи: " << encFilename << "\n";
        return false;
    }

    static const char hex[] = "0123456789ABCDEF";
    for (BYTE b : cipherBytes)
    {
        out << hex[b >> 4] << hex[b & 0x0F];
    }

    out.close();
    return true;
}

// ----------------------------
// Текущая дата/время в ISO 8601 (локальное)
// ----------------------------
std::string getCurrentDateTimeIso()
{
    SYSTEMTIME st;
    GetLocalTime(&st);

    char buf[32];
    sprintf_s(
        buf,
        "%04d-%02d-%02dT%02d:%02d:%02d",
        st.wYear,
        st.wMonth,
        st.wDay,
        st.wHour,
        st.wMinute,
        st.wSecond
    );

    return std::string(buf);
}

// ----------------------------
// Диалог добавления записи
// ----------------------------
void addRecordDialog(std::vector<Record>& records)
{
    std::cin.ignore((std::numeric_limits<std::streamsize>::max)(), '\n');

    Record rec;

    std::cout << "Введите название книги: ";
    std::getline(std::cin, rec.bookTitle);

    std::cout << "Введите номер билета (8 цифр): ";
    std::getline(std::cin, rec.ticketNumber);

    if (rec.ticketNumber.size() != 8)
    {
        std::cout << "Внимание: номер билета должен содержать 8 символов. "
            "Будет использовано то, что вы ввели.\n";
    }

    rec.dateTime = getCurrentDateTimeIso();

    std::string prevHash = "GENESIS";
    if (!records.empty())
        prevHash = records.back().storedHash;

    rec.storedHash = computeRecordHash(rec, prevHash);
    rec.valid = true;

    records.push_back(rec);

    std::cout << "Запись добавлена. Дата/время и хеш сгенерированы автоматически.\n";
}

// ----------------------------
// Проверка PIN-кода при старте
// ----------------------------
bool checkPin()
{
    // Хеш от PIN "1234", посчитанный как SHA-256 + Base64
    const std::string STORED_PIN_HASH = "A6xnQhbz4Vx2HuGl4lXwZ5U2I8iziLRFnhP5eNfIRvQ=";

    std::string pin;
    std::cout << "Введите PIN-код для доступа к приложению: ";
    std::cin >> pin;

    // Хешируем введённый PIN тем же способом
    std::string enteredHash = sha256Base64(pin);

    if (enteredHash != STORED_PIN_HASH)
    {
        std::cout << "Неверный PIN-код. Доступ запрещён.\n";

        // Чистим буфер ввода (убираем \n после >> pin)
        std::cin.ignore((std::numeric_limits<std::streamsize>::max)(), '\n');

        std::cout << "Нажмите Enter для выхода...";
        std::cin.get();  // ждём нажатия Enter

        return false;
    }

    std::cout << "PIN-код верный. Доступ разрешён.\n\n";
    return true;
}


// ----------------------------
// main()
// ----------------------------
int main()
{
    setlocale(LC_ALL, "Russian");
    
    if (!checkPin())
    {
        // Если PIN неверный – сразу выходим из приложения
        return 0;
    }

    while (true)
    {
        std::cout << "Выберите файл для проверки:\n";
        std::cout << "  1 - Корректный файл (transactions_good.enc)\n";
        std::cout << "  2 - Повреждённый файл (transactions_bad.enc)\n";
        std::cout << "  0 - Выход\n";
        std::cout << "Ваш выбор: ";

        int choice = 0;
        std::cin >> choice;

        if (!std::cin || choice == 0)
        {
            std::cout << "Выход...\n";
            break;
        }

        std::string encFilename;
        if (choice == 1)
            encFilename = "transactions_good.enc";
        else if (choice == 2)
            encFilename = "transactions_bad.enc";
        else
        {
            std::cout << "Неверный выбор.\n\n";
            continue;
        }

        std::vector<Record> records;
        if (!loadRecordsFromEncFile(encFilename, records))
        {
            std::cout << "Ошибка загрузки и расшифровки файла.\n\n";
            continue;
        }

        verifyRecords(records);

        while (true)
        {
            std::cout << "\nРабота с файлом (" << encFilename << "):\n";
            std::cout << "  1 - Показать записи\n";
            std::cout << "  2 - Добавить запись\n";
            std::cout << "  0 - Вернуться к выбору файла\n";
            std::cout << "Ваш выбор: ";

            int action = 0;
            std::cin >> action;

            if (!std::cin || action == 0)
            {
                std::cout << "Возврат к выбору файла...\n\n";
                break;
            }

            if (action == 1)
            {
                verifyRecords(records);
                printRecords(records);
            }
            else if (action == 2)
            {
                addRecordDialog(records);
                verifyRecords(records);
                printRecords(records);

                if (saveRecordsToEncFile(encFilename, records))
                {
                    std::cout << "ENC файл успешно обновлён: " << encFilename << "\n";
                }
                else
                {
                    std::cout << "Ошибка при обновлении ENC файла!\n";
                }
            }
            else
            {
                std::cout << "Неверный выбор.\n";
            }
        }
    }

    return 0;
}
