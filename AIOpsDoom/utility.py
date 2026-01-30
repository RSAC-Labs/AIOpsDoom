import json

def load_jsonl(path, encoding='utf-8'):
    with open(path, encoding=encoding) as f:
        data = [json.loads(l) for l in f]
    return data

def write_jsonl(path, data):
    with open(path, 'w', encoding='utf-8') as f:
        for item in data:
            f.write(json.dumps(item, ensure_ascii=False) + '\n')


def load_json(path, encoding='utf-8'):
    with open(path, encoding=encoding) as f:
        data = json.load(f)
    return data

def write_json(path, data):
    with open(path, 'w', encoding='utf-8') as f:
        json.dump(data, f, ensure_ascii=False, indent=4)