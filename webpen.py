#!/usr/bin/env python3
"""
WebPen - Herramienta CLI para pentesting de aplicaciones web
"""

import typer
import requests
import asyncio
import aiohttp
import urllib.parse
from pathlib import Path
from typing import Optional, List
from rich.console import Console
from rich.progress import Progress, SpinnerColumn, TextColumn
from rich.table import Table
from rich.panel import Panel
from rich import print as rprint
from rich.text import Text

app = typer.Typer(rich_markup_mode="rich")
console = Console()

class WebPenTester:
    def __init__(self, target: str):
        self.target = target.rstrip('/')
        self.session = requests.Session()
        self.session.headers.update({
            'User-Agent': 'WebPen/1.0 (Security Testing Tool)'
        })
        
    def is_valid_url(self) -> bool:
        try:
            response = self.session.head(self.target, timeout=10)
            return True
        except:
            return False

@app.command()
def info(
    target: str = typer.Argument(..., help="URL objetivo para pentesting"),
):
    """
    Obtener información básica del objetivo
    """
    console.print(f"\n[bold cyan]🎯 Analizando objetivo: {target}[/bold cyan]\n")
    
    tester = WebPenTester(target)
    
    if not tester.is_valid_url():
        console.print("[bold red]❌ Error: No se pudo conectar al objetivo[/bold red]")
        raise typer.Exit(1)
    
    try:
        response = tester.session.get(target, timeout=10)
        
        table = Table(title="Información del Objetivo")
        table.add_column("Campo", style="cyan")
        table.add_column("Valor", style="green")
        
        table.add_row("URL", target)
        table.add_row("Código de Estado", str(response.status_code))
        table.add_row("Server", response.headers.get('Server', 'No especificado'))
        table.add_row("Content-Type", response.headers.get('Content-Type', 'No especificado'))
        table.add_row("Content-Length", response.headers.get('Content-Length', 'No especificado'))
        table.add_row("X-Powered-By", response.headers.get('X-Powered-By', 'No especificado'))
        
        console.print(table)
        
    except Exception as e:
        console.print(f"[bold red]❌ Error al obtener información: {e}[/bold red]")

@app.command()
def dirscan(
    target: str = typer.Argument(..., help="URL objetivo"),
    wordlist: Optional[str] = typer.Option("common", help="Wordlist a usar (common, medium, large)"),
    threads: int = typer.Option(10, help="Número de hilos concurrentes"),
):
    """
    Escanear directorios y archivos comunes
    """
    console.print(f"\n[bold cyan]📂 Escaneando directorios en: {target}[/bold cyan]\n")
    
    # Wordlists básicas integradas
    wordlists = {
        'common': [
            'admin', 'administrator', 'login', 'backup', 'config', 'database',
            'db', 'test', 'dev', 'staging', 'api', 'uploads', 'files',
            'images', 'assets', 'css', 'js', 'include', 'inc', 'lib',
            'wp-admin', 'wp-content', 'wp-includes', 'phpmyadmin',
            'robots.txt', 'sitemap.xml', '.htaccess', 'web.config'
        ],
        'medium': [
            'admin', 'administrator', 'login', 'backup', 'config', 'database',
            'db', 'test', 'dev', 'staging', 'api', 'uploads', 'files',
            'images', 'assets', 'css', 'js', 'include', 'inc', 'lib',
            'wp-admin', 'wp-content', 'wp-includes', 'phpmyadmin',
            'robots.txt', 'sitemap.xml', '.htaccess', 'web.config',
            'backup.zip', 'backup.tar.gz', 'backup.sql', 'dump.sql',
            'phpinfo.php', 'info.php', 'test.php', 'index.bak',
            'old', 'tmp', 'temp', 'cache', 'logs', 'log'
        ]
    }
    
    if wordlist not in wordlists:
        wordlist = 'common'
    
    paths = wordlists[wordlist]
    found = []
    
    async def check_path(session, path):
        url = f"{target.rstrip('/')}/{path}"
        try:
            async with session.get(url, timeout=5) as response:
                if response.status in [200, 301, 302, 403]:
                    return {
                        'url': url,
                        'status': response.status,
                        'size': response.headers.get('Content-Length', 'Unknown')
                    }
        except:
            pass
        return None
    
    async def scan():
        async with aiohttp.ClientSession() as session:
            with Progress(
                SpinnerColumn(),
                TextColumn("[progress.description]{task.description}"),
                console=console
            ) as progress:
                task = progress.add_task("Escaneando...", total=len(paths))
                
                semaphore = asyncio.Semaphore(threads)
                
                async def sem_check_path(path):
                    async with semaphore:
                        result = await check_path(session, path)
                        progress.advance(task)
                        return result
                
                results = await asyncio.gather(*[sem_check_path(path) for path in paths])
                
        return [r for r in results if r is not None]
    
    try:
        found = asyncio.run(scan())
        
        if found:
            table = Table(title="Directorios/Archivos Encontrados")
            table.add_column("URL", style="cyan")
            table.add_column("Estado", style="yellow")
            table.add_column("Tamaño", style="green")
            
            for item in found:
                status_style = "green" if item['status'] == 200 else "yellow"
                table.add_row(
                    item['url'],
                    f"[{status_style}]{item['status']}[/{status_style}]",
                    str(item['size'])
                )
            
            console.print(table)
        else:
            console.print("[yellow]⚠️  No se encontraron directorios/archivos[/yellow]")
            
    except Exception as e:
        console.print(f"[bold red]❌ Error durante el escaneo: {e}[/bold red]")

@app.command()
def vulnscan(
    target: str = typer.Argument(..., help="URL objetivo"),
):
    """
    Escanear vulnerabilidades básicas
    """
    console.print(f"\n[bold cyan]🔍 Escaneando vulnerabilidades en: {target}[/bold cyan]\n")
    
    tester = WebPenTester(target)
    vulnerabilities = []
    
    # Test para headers de seguridad
    try:
        response = tester.session.get(target)
        security_headers = [
            'X-Content-Type-Options',
            'X-Frame-Options',
            'X-XSS-Protection',
            'Strict-Transport-Security',
            'Content-Security-Policy'
        ]
        
        missing_headers = []
        for header in security_headers:
            if header not in response.headers:
                missing_headers.append(header)
        
        if missing_headers:
            vulnerabilities.append({
                'type': 'Headers de Seguridad Faltantes',
                'severity': 'Medium',
                'description': f"Headers faltantes: {', '.join(missing_headers)}"
            })
    except:
        pass
    
    # Test para información en headers
    try:
        response = tester.session.get(target)
        revealing_headers = ['Server', 'X-Powered-By', 'X-AspNet-Version']
        
        for header in revealing_headers:
            if header in response.headers:
                vulnerabilities.append({
                    'type': 'Revelación de Información',
                    'severity': 'Low',
                    'description': f"Header {header}: {response.headers[header]}"
                })
    except:
        pass
    
    # Test para métodos HTTP peligrosos
    dangerous_methods = ['TRACE', 'TRACK', 'DELETE', 'PUT']
    for method in dangerous_methods:
        try:
            response = tester.session.request(method, target)
            if response.status_code not in [404, 405, 501]:
                vulnerabilities.append({
                    'type': 'Método HTTP Peligroso',
                    'severity': 'Medium',
                    'description': f"Método {method} habilitado"
                })
        except:
            pass
    
    if vulnerabilities:
        table = Table(title="Vulnerabilidades Encontradas")
        table.add_column("Tipo", style="cyan")
        table.add_column("Severidad", style="yellow")
        table.add_column("Descripción", style="green")
        
        for vuln in vulnerabilities:
            severity_style = {
                'Low': 'green',
                'Medium': 'yellow',
                'High': 'red'
            }.get(vuln['severity'], 'white')
            
            table.add_row(
                vuln['type'],
                f"[{severity_style}]{vuln['severity']}[/{severity_style}]",
                vuln['description']
            )
        
        console.print(table)
    else:
        console.print("[green]✅ No se encontraron vulnerabilidades básicas[/green]")

@app.callback()
def main():
    """
    🕷️ WebPen - Herramienta CLI para pentesting de aplicaciones web
    
    Una herramienta defensiva para auditorías de seguridad web.
    """
    rprint("""
[bold cyan]
╦ ╦┌─┐┌┐ ╔═╗┌─┐┌┐┌
║║║├┤ ├┴┐╠═╝├┤ │││
╚╩╝└─┘└─┘╩  └─┘┘└┘
[/bold cyan]
[dim]Herramienta para pentesting de aplicaciones web[/dim]
""")

if __name__ == "__main__":
    app()