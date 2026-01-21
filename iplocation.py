import socket
import requests
import typer
from rich.console import Console
from rich.table import Table
from rich.panel import Panel

app = typer.Typer(help="IP Geolocation Tool")
console = Console()


@app.command()
def lookup(
    hostname: str = typer.Option(..., "--host", "-h", help="Hostname or IP to geolocate"),
):
    """Geolocate an IP address or hostname."""
    with console.status(f"[bold green]Resolving {hostname}..."):
        try:
            ip_address = socket.gethostbyname(hostname)
        except socket.gaierror:
            console.print(f"[bold red]Error:[/] Could not resolve {hostname}")
            raise typer.Exit(1)

    with console.status("[bold green]Fetching geolocation data..."):
        response = requests.get(f"http://ip-api.com/json/{ip_address}")

    if response.status_code != 200:
        console.print("[bold red]Error:[/] API request failed")
        raise typer.Exit(1)

    data = response.json()
    if data["status"] != "success":
        console.print("[bold red]Error:[/] Lookup failed")
        raise typer.Exit(1)

    table = Table(show_header=False, box=None, padding=(0, 2))
    table.add_column("Field", style="cyan")
    table.add_column("Value", style="white")

    table.add_row("IP", ip_address)
    table.add_row("Country", f"{data['country']} ({data['countryCode']})")
    table.add_row("Region", data["regionName"])
    table.add_row("City", data["city"])
    table.add_row("Timezone", data["timezone"])
    table.add_row("ISP", data["isp"])
    table.add_row("Coordinates", f"{data['lat']}, {data['lon']}")

    console.print(Panel(table, title=f"[bold green]{hostname}", border_style="green"))


if __name__ == "__main__":
    app()
