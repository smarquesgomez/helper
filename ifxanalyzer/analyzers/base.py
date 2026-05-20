import os
import sys
from typing import Optional


class BaseAnalyzer:
    name: str = "Analizador base"
    description: str = ""
    order: int   = 99   # posición en la salida (99 = al final si no se define)
    output_file: str = "salida.txt"
    file_patterns: list = []

    def analyze_to_file(self, files: dict, out):
        raise NotImplementedError("Implementá analyze_to_file() en tu analizador.")

    def run(self, files: dict, out_dir: str) -> dict:
    
        try:
            import io
            buf = io.StringIO()
            self.analyze_to_file(files, buf)
            content = buf.getvalue()

            if self._has_useful_content(content):
                output_file = self.output_file
                with open(os.path.join(out_dir, output_file), "w", encoding="utf-8") as out:
                    out.write(content)
            else:
                output_file = self.output_file.replace(".txt", "_RAW.txt")
                with open(os.path.join(out_dir, output_file), "w", encoding="utf-8") as out:
                    self._write_raw_fallback(files, out)

            return {"name": self.name, "output_file": output_file, "ok": True, "error": None}
        except Exception as e:
            return {"name": self.name, "output_file": self.output_file, "ok": False, "error": str(e)}

    # ── Helpers para el fallback raw ──────────────────────────────

    @staticmethod
    def _has_useful_content(content: str) -> bool:

        SEPARATOR_CHARS = set("=-*")
        for line in content.splitlines():
            stripped = line.strip()
            if not stripped:
                continue
            if all(c in SEPARATOR_CHARS for c in stripped):
                continue
            return True
        return False

    def _write_raw_fallback(self, files: dict, out) -> None:
    
        available = [p for p in self.file_patterns if p in files]

        if not available:
            print("No se encontraron archivos de entrada para este analizador.", file=out)
            return

        print(f"[ Contenido original — formato no reconocido por el analizador '{self.name}' ]", file=out)
        print(file=out)

        for i, pattern in enumerate(available):
            if i > 0:
                print(file=out)
                print("-------------------", file=out)
                print(file=out)

            path = files[pattern]
            print(f"[ Archivo: {os.path.basename(path)} ]", file=out)
            print(file=out)
            try:
                lines = self.read_file(path)
                for line in lines:
                    print(line.rstrip("\n"), file=out)
            except Exception as e:
                print(f"Error leyendo {path}: {e}", file=out)

    # ── Helpers comunes ───────────────────────────────────────────

    @staticmethod
    def read_file(path: str) -> list:
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            return f.readlines()

    @staticmethod
    def split_into_blocks(lines: list) -> list:

        blocks = []
        current_lines = []
        current_ctx = None

        for line in lines:
            if line.startswith("File Iteration"):
                if current_lines:
                    blocks.append((current_ctx, current_lines))
                    current_lines = []
                current_ctx = line.strip()
            current_lines.append(line.rstrip("\n"))

        if current_lines:
            blocks.append((current_ctx, current_lines))

        return blocks or [(None, lines)]
