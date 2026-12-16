"""Telegram battery alerts based on Linux power-supply readings."""
from pathlib import Path

POWER_SUPPLY = Path('/sys/class/power_supply')
THRESHOLDS = (10, 25, 50)
POLL_SECONDS = 15


def read_power(root=POWER_SUPPLY):
    """Return external power and capacity for a laptop with one system battery."""
    adapters = []
    batteries = []
    for supply in root.iterdir():
        kind = (supply / 'type').read_text().strip()
        if kind == 'Battery':
            scope = supply / 'scope'
            if not scope.is_file() or scope.read_text().strip() != 'Device':
                batteries.append(supply)
        elif kind == 'Mains':
            adapters.append((supply / 'online').read_text().strip())
    if not adapters or any(value not in ('0', '1') for value in adapters) or len(batteries) != 1:
        raise ValueError('Alimentación o batería del sistema no identificada')
    capacity = int((batteries[0] / 'capacity').read_text())
    if not 0 <= capacity <= 100:
        raise ValueError('Capacidad de batería no válida')
    return '1' in adapters, capacity


class BatteryAlerts:
    def __init__(self):
        self.online = None
        self.unplugged = False
        self.last_threshold = 101

    def check(self, online, capacity, send):
        if online:
            self.unplugged = False
            self.last_threshold = 101
        elif self.online is True:
            self.unplugged = True
        self.online = online
        if online:
            return

        threshold = next((level for level in THRESHOLDS if capacity <= level), None)
        new_threshold = threshold is not None and threshold < self.last_threshold
        if not self.unplugged and not new_threshold:
            return

        message = f'🔋 Batería del portátil: {capacity} %.'
        if self.unplugged:
            message = '🔌 Cargador desconectado. ' + message
        if new_threshold and threshold == 10:
            message += ' ⚠️ Conecta el cargador.'
        send(message)
        self.unplugged = False
        if new_threshold:
            self.last_threshold = threshold


def monitor_battery(stop, send):
    alerts = BatteryAlerts()
    reading_failed = delivery_failed = False
    while not stop.is_set():
        try:
            online, capacity = read_power()
        except (OSError, ValueError):
            if not reading_failed:
                print('Avisos de batería: no se pudo leer el estado de alimentación.', flush=True)
            reading_failed = True
        else:
            reading_failed = False
            if stop.is_set():
                return
            try:
                alerts.check(online, capacity, send)
            except RuntimeError:
                if not delivery_failed:
                    print('Avisos de batería: Telegram no disponible; se reintentará.', flush=True)
                delivery_failed = True
            else:
                delivery_failed = False
        stop.wait(POLL_SECONDS)
