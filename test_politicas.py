import unittest

import politicas as p
import simulador


class Politicas(unittest.TestCase):
    def test_version_final_cumple_los_46_casos(self):
        filas = [f for grupo in simulador.todos("v3").values() for f in grupo]
        self.assertEqual(len(filas), 46)
        for nombre, esperado, obtenido, _ in filas:
            with self.subTest(nombre):
                self.assertEqual(obtenido, esperado)

    def test_version_anterior_solo_falla_en_el_directorio(self):
        fallas = [f[0] for f in simulador.probar_red("v2") if f[1] != f[2]]
        self.assertEqual(fallas, ["La API comprometida intenta llegar al directorio"])

    def test_lo_desconocido_se_deniega(self):
        self.assertEqual(p.evaluar_firewall("nadie", "bd", "sql"), ("DENEGAR", 21))
        self.assertEqual(p.decidir_acceso("nadie", "bd", {"mfa": True}), "DENEGAR")
        self.assertEqual(p.decidir_acceso("cliente", "transferencia", {}), "DENEGAR")


if __name__ == "__main__":
    unittest.main()
