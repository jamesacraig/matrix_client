"""Entry point: python -m matrix_client.tui  OR  matrix-tui"""

from matrix_client.tui import MatrixTUI


def main():
    app = MatrixTUI()
    app.run()


if __name__ == "__main__":
    main()
