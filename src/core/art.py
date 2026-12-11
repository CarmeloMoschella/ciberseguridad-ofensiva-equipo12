"""Arte ASCII original de bienvenida (Equipo 12). Solo ASCII imprimible."""
import random

SUBTITLE = "Herramienta de auditoria ofensiva - Uso academico - Equipo 12"

_SHIELD = r"""
          _.-------._
        .'  .-----.  '.
       /   /  E-12  \   \
      |   |  -----  |   |
      |   |  AUDIT  |   |
       \   \  CLI   /   /
        '.  '-----'  .'
          '-._____.-'
        OWASP WEB TOP 10
"""

_PADLOCK = r"""
            .-~~~~-.
           /  .--.  \
          |  /    \  |
          |  |    |  |
       .-----------------.
       |    EQUIPO 12    |
       |    [ ACCESS ]   |
       |   ___________   |
       '-----------------'
        auditar para proteger
"""

_TERMINAL = r"""
  +----------------------------------------------------+
  | [x] [-] [ ]   equipo12@lab: ~                      |
  +----------------------------------------------------+
  | $ ./audit recon --target 127.0.0.1                 |
  | [*] Alcance: laboratorio local autorizado          |
  | [*] Modulos: recon | scan | exploit                |
  | [+] OWASP WEB TOP 10 (2021)                        |
  | $ _                                                |
  +----------------------------------------------------+
"""

_LETTERS = r"""
   ###   #   #  ####   ###  #####
  #   #  #   #  #   #   #     #
  #####  #   #  #   #   #     #
  #   #  #   #  #   #   #     #
  #   #   ###   ####   ###    #

   EQUIPO 12  //  AUDIT CLI  //  UCAB
   ----------------------------------
"""

_BIRD = r"""
              __
          .-'`  `'-.__
       .-'   ,--.     `-.
      /  .-./ o  \       \___
     |  /   `----'\          `>
      \ \    ____/ /    ___.-'
       `-\`-'     / .--'
          `-.__.-' /
         __/ /  \ \__
        /___/    \___\
  CRESTA EQUIPO 12 - OWASP WEB TOP 10
"""

BANNERS = [b.strip("\n") for b in (_SHIELD, _PADLOCK, _TERMINAL, _LETTERS, _BIRD)]


def pick_banner(rng=None):
    rng = rng if rng is not None else random.Random()
    return rng.choice(BANNERS)


def greeting(rng=None):
    return pick_banner(rng) + "\n\n" + SUBTITLE
