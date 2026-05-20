"""
BaseAnalyzer: clase base que deben heredar todos los analizadores.

Para crear un nuevo analizador:
  1. Creá un archivo .py en la carpeta analyzers/
  2. Importá BaseAnalyzer y heredá de ella
  3. Definí los atributos de clase y el método analyze_to_file()

Ejemplo mínimo:
  from analyzers.base import BaseAnalyzer

  class MiAnalizador(BaseAnalyzer):
      name         = "Mi Analizador"
      description  = "Qué hace este analizador"
      order        = 10
      output_file  = "salida_mi_analizador.txt"   # nombre del .txt de salida
      file_patterns = ["onstat.g.xxx"]             # archivos que consume

      def analyze_to_file(self, files: dict, out):
          # files = {patron: ruta_absoluta}
          # out   = file object abierto para escribir
          path = files.get("onstat.g.xxx")
          lines = self.read_file(path)
          print("Mi análisis", file=out)
          # ...
"""

import os
import sys
from typing import Optional


class BaseAnalyzer:
    """
    Clase base para todos los analizadores.

    Atributos de clase a definir en cada subclase:
      name          (str)  : nombre legible del analizador
      description   (str)  : qué analiza
      order
      output_file   (str)  : nombre del archivo .txt de salida
      file_patterns (list) : prefijos de archivos que necesita
                             ej: ["onstat.g.ckp"] o ["onstat.g.act", "onstat.g.glo"]
    """
    name: str = "Analizador base"
    description: str = ""
    order: int   = 99   # posición en la salida (99 = al final si no se define)
    output_file: str = "salida.txt"
    file_patterns: list = []

    def analyze_to_file(self, files: dict, out):
        """
        Recibe un dict {patron: ruta_absoluta} y un file object para escribir.
        Debe ser implementado por cada subclase.
        """
        raise NotImplementedError("Implementá analyze_to_file() en tu analizador.")

    def run(self, files: dict, out_dir: str) -> dict:
        """
        Ejecuta el análisis y escribe el .txt en out_dir.
        Si el análisis no produce información útil (output vacío o solo
        líneas de separación/encabezado), vuelca el contenido raw de los
        archivos onstat relevantes separados por '-------------------'.
        Devuelve {"name", "output_file", "ok", "error"}.
        """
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
        """
        Devuelve True si el contenido tiene al menos una línea 'útil',
        es decir, una línea que no sea solo separadores (=, -, *) ni vacía.
        """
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
        """
        Escribe el contenido raw de los archivos onstat requeridos por este
        analizador. Si hay más de uno, los separa con '-------------------'.
        """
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
        """Lee un archivo y devuelve sus líneas."""
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            return f.readlines()

    @staticmethod
    def split_into_blocks(lines: list) -> list:
        """
        Separa líneas en bloques por 'File Iteration ...'.
        Devuelve lista de (contexto, [líneas]).
        """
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
