@echo off
chcp 65001 >nul 2>&1
setlocal enabledelayedexpansion

echo ========================================
echo   Тестирование Rijndael CLI утилиты
echo ========================================
echo.

REM Проверка наличия утилиты
if not exist "rijndael-cli.exe" (
    echo [ОШИБКА] Файл rijndael-cli.exe не найден!
    echo Сначала соберите утилиту: make -f makefile.gcc
    pause
    exit /b 1
)

echo [OK] Утилита rijndael-cli.exe найдена
echo.

REM Сохраняем путь к утилите
set CLI_APP=rijndael-cli.exe

REM Создание тестовой директории
if not exist "test_results" mkdir test_results
cd test_results

REM После перехода в папку используем относительный путь к утилите
set CLI_APP=..\rijndael-cli.exe

REM Очистка предыдущих тестов
del /q *.* >nul 2>&1

echo ========================================
echo   Тест 1: Базовое шифрование AES-128 ECB
echo ========================================
echo Тестовое сообщение > test1_input.txt
echo Тестовое сообщение >> test1_input.txt
echo.

%CLI_APP% encrypt test1_input.txt test1_encrypted.bin 000102030405060708090a0b0c0d0e0f -m ecb -v
if errorlevel 1 (
    echo [ОШИБКА] Шифрование не удалось!
    goto :cleanup
)
echo.

%CLI_APP% decrypt test1_encrypted.bin test1_decrypted.txt 000102030405060708090a0b0c0d0e0f -m ecb -v
if errorlevel 1 (
    echo [ОШИБКА] Дешифрование не удалось!
    goto :cleanup
)
echo.

fc test1_input.txt test1_decrypted.txt >nul
if errorlevel 1 (
    echo [ОШИБКА] Файлы не совпадают!
    goto :cleanup
) else (
    echo [OK] Файлы идентичны - тест пройден!
)
echo.
echo.

REM ========================================
echo   Тест 2: AES-128 CBC режим
echo ========================================
echo Сообщение для CBC режима > test2_input.txt
echo Вторая строка >> test2_input.txt
echo Третья строка с русским текстом >> test2_input.txt
echo.

%CLI_APP% encrypt test2_input.txt test2_encrypted.bin 000102030405060708090a0b0c0d0e0f -m cbc -v
if errorlevel 1 (
    echo [ОШИБКА] Шифрование CBC не удалось!
    goto :cleanup
)
echo.

%CLI_APP% decrypt test2_encrypted.bin test2_decrypted.txt 000102030405060708090a0b0c0d0e0f -m cbc -v
if errorlevel 1 (
    echo [ОШИБКА] Дешифрование CBC не удалось!
    goto :cleanup
)
echo.

fc test2_input.txt test2_decrypted.txt >nul
if errorlevel 1 (
    echo [ОШИБКА] Файлы CBC не совпадают!
    goto :cleanup
) else (
    echo [OK] CBC режим работает корректно!
)
echo.
echo.

REM ========================================
echo   Тест 3: AES-192 ECB
echo ========================================
echo Тест для ключа 192 бита > test3_input.txt
echo.

%CLI_APP% encrypt test3_input.txt test3_encrypted.bin 000102030405060708090a0b0c0d0e0f1011121314151617 -k 192 -m ecb -v
if errorlevel 1 (
    echo [ОШИБКА] Шифрование AES-192 не удалось!
    goto :cleanup
)
echo.

%CLI_APP% decrypt test3_encrypted.bin test3_decrypted.txt 000102030405060708090a0b0c0d0e0f1011121314151617 -k 192 -m ecb -v
if errorlevel 1 (
    echo [ОШИБКА] Дешифрование AES-192 не удалось!
    goto :cleanup
)
echo.

fc test3_input.txt test3_decrypted.txt >nul
if errorlevel 1 (
    echo [ОШИБКА] Файлы AES-192 не совпадают!
    goto :cleanup
) else (
    echo [OK] AES-192 работает корректно!
)
echo.
echo.

REM ========================================
echo   Тест 4: AES-256 CBC
echo ========================================
echo Тест для AES-256 в режиме CBC > test4_input.txt
echo Длинное сообщение для проверки padding >> test4_input.txt
echo.

%CLI_APP% encrypt test4_input.txt test4_encrypted.bin 000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f -k 256 -m cbc -v
if errorlevel 1 (
    echo [ОШИБКА] Шифрование AES-256 CBC не удалось!
    goto :cleanup
)
echo.

%CLI_APP% decrypt test4_encrypted.bin test4_decrypted.txt 000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f -k 256 -m cbc -v
if errorlevel 1 (
    echo [ОШИБКА] Дешифрование AES-256 CBC не удалось!
    goto :cleanup
)
echo.

fc test4_input.txt test4_decrypted.txt >nul
if errorlevel 1 (
    echo [ОШИБКА] Файлы AES-256 CBC не совпадают!
    goto :cleanup
) else (
    echo [OK] AES-256 CBC работает корректно!
)
echo.
echo.

REM ========================================
echo   Тест 5: Большой файл
echo ========================================
echo Создание тестового файла размером ~1KB...
(
    for /L %%i in (1,1,100) do echo Строка номер %%i - это тестовое сообщение для проверки работы с большими файлами
) > test5_input.txt
echo.

%CLI_APP% encrypt test5_input.txt test5_encrypted.bin 000102030405060708090a0b0c0d0e0f -m ecb -v
if errorlevel 1 (
    echo [ОШИБКА] Шифрование большого файла не удалось!
    goto :cleanup
)
echo.

%CLI_APP% decrypt test5_encrypted.bin test5_decrypted.txt 000102030405060708090a0b0c0d0e0f -m ecb -v
if errorlevel 1 (
    echo [ОШИБКА] Дешифрование большого файла не удалось!
    goto :cleanup
)
echo.

fc test5_input.txt test5_decrypted.txt >nul
if errorlevel 1 (
    echo [ОШИБКА] Большие файлы не совпадают!
    goto :cleanup
) else (
    echo [OK] Работа с большими файлами работает корректно!
)
echo.
echo.

REM ========================================
echo   Тест 6: Файл с точным размером блока
echo ========================================
REM Создаём файл ровно 16 байт (1 блок)
echo 123456789012345 > test6_input.txt
REM Добавляем ещё один байт чтобы было 16
echo 6 >> test6_input.txt
echo.

%CLI_APP% encrypt test6_input.txt test6_encrypted.bin 000102030405060708090a0b0c0d0e0f -m ecb -v
if errorlevel 1 (
    echo [ОШИБКА] Шифрование не удалось!
    goto :cleanup
)
echo.

%CLI_APP% decrypt test6_encrypted.bin test6_decrypted.txt 000102030405060708090a0b0c0d0e0f -m ecb -v
if errorlevel 1 (
    echo [ОШИБКА] Дешифрование не удалось!
    goto :cleanup
)
echo.

fc test6_input.txt test6_decrypted.txt >nul
if errorlevel 1 (
    echo [ОШИБКА] Файлы не совпадают!
    goto :cleanup
) else (
    echo [OK] Файл с точным размером блока обрабатывается корректно!
)
echo.
echo.

REM ========================================
echo   Тест 7: Проверка разных ключей
echo ========================================
echo Проверка что разные ключи дают разный результат > test7_input.txt
echo.

REM Шифруем с первым ключом
%CLI_APP% encrypt test7_input.txt test7_enc1.bin 000102030405060708090a0b0c0d0e0f -m ecb >nul 2>&1
if errorlevel 1 goto :cleanup

REM Шифруем со вторым ключом
%CLI_APP% encrypt test7_input.txt test7_enc2.bin 11111111111111111111111111111111 -m ecb >nul 2>&1
if errorlevel 1 goto :cleanup

fc test7_enc1.bin test7_enc2.bin >nul
if not errorlevel 1 (
    echo [ОШИБКА] Разные ключи дали одинаковый результат!
    goto :cleanup
) else (
    echo [OK] Разные ключи дают разные результаты - правильно!
)
echo.
echo.

REM ========================================
echo   Тест 8: Неверный ключ при дешифровании
echo ========================================
echo Тест неверного ключа > test8_input.txt
echo.

%CLI_APP% encrypt test8_input.txt test8_encrypted.bin 000102030405060708090a0b0c0d0e0f -m ecb >nul 2>&1
if errorlevel 1 goto :cleanup

REM Пытаемся расшифровать неверным ключом
%CLI_APP% decrypt test8_encrypted.bin test8_wrong.txt 11111111111111111111111111111111 -m ecb >nul 2>&1
if errorlevel 1 (
    echo [OK] Утилита корректно обработала неверный ключ!
) else (
    REM Проверяем что результат отличается
    fc test8_input.txt test8_wrong.txt >nul
    if errorlevel 1 (
        echo [OK] Неверный ключ дал неверный результат - как и должно быть!
    ) else (
        echo [ВНИМАНИЕ] Неверный ключ дал правильный результат - это странно!
    )
)
echo.
echo.

REM ========================================
echo   Тест 9: CBC с пользовательским IV
echo ========================================
echo Тест с пользовательским IV > test9_input.txt
echo.

%CLI_APP% encrypt test9_input.txt test9_encrypted.bin 000102030405060708090a0b0c0d0e0f -m cbc -i f0e1d2c3b4a5968778695a4b3c2d1e0f -v
if errorlevel 1 (
    echo [ОШИБКА] Шифрование с пользовательским IV не удалось!
    goto :cleanup
)
echo.

%CLI_APP% decrypt test9_encrypted.bin test9_decrypted.txt 000102030405060708090a0b0c0d0e0f -m cbc -i f0e1d2c3b4a5968778695a4b3c2d1e0f -v
if errorlevel 1 (
    echo [ОШИБКА] Дешифрование с пользовательским IV не удалось!
    goto :cleanup
)
echo.

fc test9_input.txt test9_decrypted.txt >nul
if errorlevel 1 (
    echo [ОШИБКА] Файлы с пользовательским IV не совпадают!
    goto :cleanup
) else (
    echo [OK] Работа с пользовательским IV корректна!
)
echo.
echo.

REM ========================================
echo   Итоговая статистика
echo ========================================
echo.
echo Все тесты завершены!
echo Тестовые файлы сохранены в папке test_results
echo.
echo Проверка размеров файлов:
for %%f in (test*_encrypted.bin) do (
    if exist %%f (
        for %%A in (%%f) do echo   %%f - !%%~zA байт
    )
)
echo.

:cleanup
cd ..
echo ========================================
echo   Результаты тестирования
echo ========================================
echo Если вы дошли до этого места без ошибок, все тесты пройдены!
echo Файлы для проверки находятся в папке test_results
echo.
pause

