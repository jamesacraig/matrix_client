"""Entry point: python -m matrix_client.tui"""

from matrix_client.tui import MatrixTUI

if __name__ == "__main__":
    app = MatrixTUI()
    app.run()
