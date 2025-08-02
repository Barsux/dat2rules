import os
import json
import requests
import argparse
import geosite_pb2
from typing import Dict, List

NECESSARY_KEYS = ("type", "values", "outbound")
NECESSARY_TYPES = ("DOMAIN", "DOMAIN-SUFFIX", "DOMAIN-KEYWORD", "DOMAIN-REGEX", "IP-CIDR", "IP-CIDR6", "GEOIP", "SRC-IP-CIDR", "DST-PORT", "SRC-PORT", "DAT")

def parse_args():
    parser = argparse.ArgumentParser(description="Конвертер GeoSite DAT и своих правил в Mihomo RULES формат.")
    parser.add_argument("config", type=str, help="Путь к файлу с пользовательскими правилами в формате JSON.")
    return parser.parse_args()


class DatParser:
    PORTABILITY_MAP = {
        "domain": "DOMAIN-SUFFIX",
        "keyword": "DOMAIN-KEYWORD",
        "ip": "IP-CIDR",
        "regexp": "DOMAIN-REGEX",
        "full": "DOMAIN"
    }

    @staticmethod
    def read_local_dat_file(dat_filename: str) -> geosite_pb2.GeoSiteList:
        """Читает локальный DAT файл и возвращает распарсенный GeoSiteList."""
        with open(dat_filename, "rb") as f:
            data = f.read()
        parsed = geosite_pb2.GeoSiteList()
        parsed.ParseFromString(data)
        return parsed

    @staticmethod
    def read_external_dat_file(dat_url: str, retries=3) -> geosite_pb2.GeoSiteList:
        """Загружает DAT файл по URL и возвращает распарсенный GeoSiteList."""
        for _ in range(retries):
            try:
                response = requests.get(dat_url, timeout=10)
                response.raise_for_status()
                parsed = geosite_pb2.GeoSiteList()
                parsed.ParseFromString(response.content)
                return parsed
            except requests.RequestException as e:
                print(f"Ошибка при загрузке DAT файла: {e}")
                raise Exception("Не удалось загрузить DAT файл после нескольких попыток.")
        return None

    @staticmethod
    def parse_dat_data(dat_data: geosite_pb2.GeoSiteList) -> Dict[str, List[tuple[str, str]]]:
        """Парсит данные из GeoSiteList и возвращает словарь с доменами по категориям."""
        domain_map = {}
        for site in dat_data.entry:
            category = site.country_code.strip().lower()
            domain_map[category] = []
            for d in site.domain:
                dtype = geosite_pb2.Domain.Type.Name(d.type).lower()
                if dtype not in DatParser.PORTABILITY_MAP:
                    continue
                dtype = DatParser.PORTABILITY_MAP[dtype]
                value = d.value.strip().lower()
                domain_map[category].append((dtype, value))
        return domain_map

def parse_custom_rules(custom_rules: List[Dict]) -> List[str]:
    """Парсит пользовательские правила и возвращает словарь с доменами по категориям."""
    custom_rules_lines = []
    for rule in custom_rules:
        if not all(key in rule for key in NECESSARY_KEYS):
            print(f"Ошибка. Пропущено обязательное поле в правиле: {rule}")
            exit(1)
        rule_type = rule["type"]
        if rule_type not in NECESSARY_TYPES:
            print(f"Ошибка. Неизвестный тип правила: {rule_type}")
            exit(1)

        if rule_type == "DAT":
            continue

        rule_values = rule.get("values", [])
        if not rule_values:
            print(f"Ошибка. Пустой список значений в правиле: {rule}")
            exit(1)
        rule_outbound = rule["outbound"]
        for value in rule_values:
            custom_rules_lines.append(f"{rule_type},{value.strip()},{rule_outbound.strip()}")
    return custom_rules_lines

def perform_dat_rules(custom_rules: List[Dict], dat_rules: Dict[str, List[tuple[str, str]]]) -> List[str]:
    """Обрабатывает DAT правила и возвращает список строк для правил."""
    dat_rules_lines = []
    # Ищем среди всех правил - с type DAT
    for rule in custom_rules:
        if rule["type"] != "DAT":
            continue

        rule_values = rule.get("values", [])
        rule_values = list(map(lambda x: x.strip().lower(), rule_values))
        if not rule_values:
            print(f"Ошибка. Пустой список значений в DAT правиле: {rule}")
            exit(1)

        rule_outbound = rule["outbound"]
        for rule in rule_values:
            try:
                dat_name, rule_value = rule.strip().split(':')
            except Exception as e:
                print(f"Ошибка. Некорректный формат DAT правила: {rule}, ошибка: {e}")
                exit(1)
            
            if not rule_value in dat_rules[dat_name]:
                print(f"Ошибка. Правило {rule_value} не найдено в DAT файле {dat_name}.")
                exit(1)
            for dtype, value in dat_rules[dat_name][rule_value]:
                dat_rules_lines.append(f"{dtype},{value},{rule_outbound}")
    return dat_rules_lines


def perform_lines_to_rules(lines: List[str]) -> str:
    """Преобразует список строк в формат правил."""
    rules = "rules:\n"
    for line in lines:
        rules += f"  - {line.strip()}\n"
    return rules

def main():
    args = parse_args()

    if not args.config:
        print("Необходимо указать либо файл DAT, либо файл с пользовательскими правилами.")
        return

    # Считываем пользовательские правила
    try:
        with open(args.config, "r", encoding="utf-8") as f:
            custom_file = json.load(f)
    except FileNotFoundError:
        print(f"Файл с пользовательскими правилами не найден: {args.config}")
        return
    
    lines = []
    custom_rules = custom_file.get("rules", [])
    if not custom_rules:
        print("Ошибка. В файле с пользовательскими правилами не найдено правил.")
        exit(1)
    
    custom_rules_lines = parse_custom_rules(custom_rules)
    lines.extend(custom_rules_lines)


    got_dat_config = False
    # Выдёргиваем директорию с DAT файлами
    dat_files_path = custom_file.get("dat_files_directory", None)
    dat_rules = {}
    if dat_files_path:
        got_dat_config = True
        # Если указана директория с DAT файлами, но такой директории нет - ошиибка
        try:
            dat_files_path = os.path.abspath(dat_files_path)
        except FileNotFoundError:
            print(f"Ошибка. Путь к директории DAT файлов не найден: {dat_files_path}")
            exit(1)

        # Если указана директория с DAT файлами, но их нет - ошиибка
        dat_files = [f for f in os.listdir(dat_files_path) if f.endswith('.dat')]
        if not dat_files:
            print(f"Ошибка. В директории {dat_files_path} не найдено DAT файлов.")
            exit(1)

        # Парсим локальные DAT файлы        
        for dat_file in dat_files:
            """
            try:
                dat_data = DatParser.read_local_dat_file(os.path.join(dat_files_path, dat_file))
                parsed_data = DatParser.parse_dat_data(dat_data)
                dat_rules[dat_file] = parsed_data
            except Exception as e:
                print(f"Ошибка. Ошибка при обработке файла {dat_file}: {e}")
                exit(1)
            """
            dat_data = DatParser.read_local_dat_file(os.path.join(dat_files_path, dat_file))
            parsed_data = DatParser.parse_dat_data(dat_data)
            dat_rules[dat_file] = parsed_data


    dat_urls = custom_file.get("dat_urls", [])
    if dat_urls:
        got_dat_config = True
        if not isinstance(dat_urls, list):
            print("Ошибка. Параметр 'dat_urls' должен быть списком URL.")
            exit(1)

        for dat_data in dat_urls:
            try:
                dat_name = dat_data["name"].strip().lower()
                dat_url = dat_data["url"].strip()
                if not dat_name or not dat_url:
                    print("Ошибка. Параметр 'dat_name' и 'url' должны быть указаны в каждом элементе 'dat_urls'.")
                    exit(1)
                
                dat_data = DatParser.read_external_dat_file(dat_url)
                parsed_data = DatParser.parse_dat_data(dat_data)

                if dat_name in dat_rules:
                    print("Ошибка. Конфликт имен DAT файлов. Пожалуйста, убедитесь, что имена уникальны.")
                    exit(1)

                dat_rules[dat_name] = parsed_data
            except Exception as e:
                print(f"Ошибка. Ошибка при обработке URL {dat_url}: {e}")
                exit(1)

    dat_lines = perform_dat_rules(custom_rules, dat_rules)
    lines.extend(dat_lines)
    
    rule = perform_lines_to_rules(lines)
    
    path = custom_file.get("rules_filepath", None)
    if not path:
        path = "rules.yaml"
    
    try:
        with open(path, "w", encoding="utf-8") as f:
            f.write(rule)
        print(f"Правила успешно записаны в файл: {path}")
    except Exception as e:
        print(f"Ошибка при записи правил в файл: {e}")
        exit(1)
    

if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\nОперация прервана пользователем.")
    finally:
        print("Завершение работы скрипта.")