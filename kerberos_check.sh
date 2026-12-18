#!/bin/bash
set -euo pipefail

# Проверка Kerberos на Linux

# Проверка наличия конфигурационного файла Kerberos
if [ -f /etc/krb5.conf ]; then
    echo "Конфигурационный файл Kerberos найден: /etc/krb5.conf"
else
    echo "Ошибка: Конфигурационный файл Kerberos не найден (/etc/krb5.conf)" >&2
    exit 1
fi

# Проверка наличия утилиты kinit
if ! command -v kinit > /dev/null 2>&1; then
    echo "Ошибка: Утилита kinit не установлена" >&2
    exit 1
fi

# Тестовый пользователь Kerberos (заменить на реальный)
TEST_USER="testuser@EXAMPLE.COM"

# Попытка получения билета Kerberos
echo "Попытка получения билета Kerberos для пользователя $TEST_USER..."
kinit $TEST_USER 2>/dev/null

if [ $? -eq 0 ]; then
    echo "Успешно: Получен билет Kerberos для пользователя $TEST_USER"
    klist
else
    echo "Ошибка: Не удалось получить билет Kerberos для пользователя $TEST_USER" >&2
    exit 1
fi

# Проверка наличия пакета krb5-user (для Debian/Ubuntu)
if [ -f /etc/debian_version ]; then
    if ! dpkg -s krb5-user > /dev/null 2>&1; then
        echo "Предупреждение: Пакет krb5-user не установлен" >&2
    fi
fi

# Проверка наличия пакета krb5-workstation (для RHEL/CentOS)
if [ -f /etc/redhat-release ]; then
    if ! rpm -q krb5-workstation > /dev/null 2>&1; then
        echo "Предупреждение: Пакет krb5-workstation не установлен" >&2
    fi
fi

exit 0