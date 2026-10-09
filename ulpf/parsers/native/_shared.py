import re
def split_unescaped(text: str, delimiter: str) -> list[str]:
    
    pattern = re.escape("\\") + re.escape(delimiter)  
    placeholder = "\x00"
    protected = re.sub(pattern, placeholder, text)
    parts = protected.split(delimiter)
    return [p.replace(placeholder, delimiter) for p in parts]