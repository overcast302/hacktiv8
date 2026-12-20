import asyncio
import sys
import threading

from PyQt5.QtWidgets import (
    QApplication, QMainWindow, QWidget, QDialog,
    QVBoxLayout, QHBoxLayout, QFormLayout,
    QPushButton, QLabel, QMessageBox,
    QSpinBox, QDialogButtonBox
)
from PyQt5.QtCore import QSettings, Qt, QThread, pyqtSignal

from pymobiledevice3.lockdown import create_using_usbmux

from exploits import get_exploit
from exploits.common import parse_version
from exploits.itunesstored.itunesstored import DEFAULT_ATTEMPTS

POLL_INTERVAL = 1.0


def load_settings():
    settings = QSettings()
    return {
        'attempts': settings.value('attempts', DEFAULT_ATTEMPTS, int),
    }


def save_settings(settings):
    out = QSettings()
    out.setValue('attempts', settings['attempts'])


class SettingsDialog(QDialog):
    def __init__(self, settings, parent=None):
        super().__init__(parent)
        self.setWindowTitle('Settings')

        self.attempts = QSpinBox()
        self.attempts.setRange(1, 99)
        self.attempts.setValue(settings['attempts'])

        layout = QFormLayout(self)
        layout.setLabelAlignment(Qt.AlignLeft | Qt.AlignVCenter)
        layout.addRow(QLabel('<b>itunesstored</b>'))
        layout.addRow('Attempts:', self.attempts)

        buttons = QDialogButtonBox(QDialogButtonBox.Save | QDialogButtonBox.Cancel)
        buttons.accepted.connect(self.accept)
        buttons.rejected.connect(self.reject)
        layout.addRow(buttons)

    def values(self):
        return {
            'attempts': self.attempts.value(),
        }


class DeviceWorker(QThread):
    """Runs all device I/O on a background event loop.

    usbmux/SSH operations are blocking and can take a long time (pairing,
    probing a jailbroken device, ...).  Keeping them off the Qt main thread
    is what keeps the window responsive while polling or activating.
    """

    status = pyqtSignal(str)
    success = pyqtSignal(str)
    error = pyqtSignal(str)
    state_changed = pyqtSignal(str, bool)

    def __init__(self, settings, parent=None):
        super().__init__(parent)
        self.settings = settings
        self._stop = threading.Event()
        self._lock = threading.Lock()
        self._activation_settings = None
        self._loop = None
        self._wake = None
        self._task = None

    def request_activation(self, settings):
        with self._lock:
            self._activation_settings = settings
            loop, wake = self._loop, self._wake
        if loop is not None and wake is not None:
            try:
                loop.call_soon_threadsafe(wake.set)
            except RuntimeError:
                pass

    def stop(self):
        self._stop.set()
        with self._lock:
            loop, wake, task = self._loop, self._wake, self._task
        if loop is not None and wake is not None and task is not None:
            try:
                loop.call_soon_threadsafe(wake.set)
                loop.call_soon_threadsafe(task.cancel)
            except RuntimeError:
                pass

    def run(self):
        asyncio.run(self._run())

    async def _run(self):
        loop = asyncio.get_running_loop()
        wake = asyncio.Event()
        with self._lock:
            self._loop = loop
            self._wake = wake
            self._task = asyncio.current_task()

        try:
            while not self._stop.is_set():
                wake.clear()
                with self._lock:
                    settings = self._activation_settings
                    self._activation_settings = None

                if settings is not None:
                    await self._activate(settings)
                    continue

                await self._poll_once()
                try:
                    await asyncio.wait_for(wake.wait(), timeout=POLL_INTERVAL)
                except asyncio.TimeoutError:
                    pass
        except asyncio.CancelledError:
            pass

    async def _poll_once(self):
        try:
            text, enabled = await self._detect_device()
        except Exception:
            text, enabled = 'No device connected', False

        if not self._stop.is_set():
            self.state_changed.emit(text, enabled)

    async def _detect_device(self):
        lockdown = await create_using_usbmux()
        try:
            values = await lockdown.get_value()

            product = values.get('ProductType')
            version = values.get('ProductVersion')
            build = values.get('BuildVersion')
            version_tuple = parse_version(version)
            exploit_cls = await get_exploit(version_tuple, lockdown.udid)

            if exploit_cls is None:
                return f'Unsupported {product} iOS version: {version}', False

            if not await exploit_cls.available(
                product, build, lockdown.udid, **self.settings
            ):
                return exploit_cls.unavailable.format(
                    product=product, version=version
                ), False

            return f'Connected: {product} ({version})', True
        finally:
            await lockdown.close()

    async def _activate(self, settings):
        try:
            message = await self._run_activation(settings)
        except asyncio.CancelledError:
            raise
        except TimeoutError:
            self.error.emit(
                'Device did not reconnect in time. Please ensure it is connected and try again.'
            )
        except Exception as e:
            self.error.emit(repr(e))
        else:
            if message is None:
                self.error.emit('Unsupported iOS version')
            else:
                self.success.emit(message)

    async def _run_activation(self, settings):
        lockdown = await create_using_usbmux()
        try:
            values = await lockdown.get_value()

            if values.get('ActivationState') == 'Activated':
                return 'Device is already activated'

            exploit_cls = await get_exploit(
                parse_version(values.get('ProductVersion')), lockdown.udid
            )
            if exploit_cls is None:
                return None

            self.status.emit('Activating device...')
            await exploit_cls(log=self.status.emit, **settings).run(lockdown)
            return 'Done!'
        finally:
            await lockdown.close()


class MainWindow(QMainWindow):
    def __init__(self):
        super().__init__()

        self.setWindowTitle('hacktiv8 v1.3.0')
        self.setFixedSize(500, 200)

        self.settings = load_settings()
        self.activating = False

        self.status = QLabel('No device connected')
        self.activate = QPushButton('Activate Device')
        self.activate.setEnabled(False)

        self.settings_btn = QPushButton('\u2699')
        self.settings_btn.setFixedWidth(36)
        self.settings_btn.setToolTip('Settings')
        self.settings_btn.clicked.connect(self.open_settings)

        row = QHBoxLayout()
        row.setSpacing(4)
        row.addWidget(self.activate)
        row.addWidget(self.settings_btn)

        layout = QVBoxLayout()
        layout.addWidget(self.status)
        layout.addLayout(row)

        container = QWidget()
        container.setLayout(layout)
        self.setCentralWidget(container)

        self.activate.clicked.connect(self.start_activation)

        self.worker = DeviceWorker(self.settings, self)
        self.worker.status.connect(self.status.setText)
        self.worker.state_changed.connect(self.on_state_changed)
        self.worker.success.connect(self.on_success)
        self.worker.error.connect(self.on_error)
        self.worker.start()

    def on_state_changed(self, text, enabled):
        if not self.activating:
            self._set_state(text, enabled)

    def _set_state(self, text, enabled):
        self.status.setText(text)
        self.activate.setEnabled(enabled)

    def open_settings(self):
        dialog = SettingsDialog(self.settings, self)
        if dialog.exec_() == QDialog.Accepted:
            self.settings = dialog.values()
            save_settings(self.settings)
            self.worker.settings = self.settings

    def start_activation(self):
        if self.activating:
            return

        QMessageBox.information(
            self,
            'Info',
            'Your device will now be activated. Your device will reboot during the process.'
        )

        self.activating = True
        self.activate.setEnabled(False)
        self.worker.request_activation(dict(self.settings))

    def on_success(self, msg):
        self.status.setText(msg)
        QMessageBox.information(self, 'Success', msg)
        self.activating = False
        self.activate.setEnabled(True)

    def on_error(self, msg):
        QMessageBox.critical(self, 'Error', msg)
        self.status.setText('Error occurred')
        self.activating = False

    def closeEvent(self, event):
        self.worker.stop()
        if not self.worker.wait(5000):
            self.worker.terminate()
            self.worker.wait()
        super().closeEvent(event)


if __name__ == '__main__':
    app = QApplication(sys.argv)
    window = MainWindow()
    window.show()
    sys.exit(app.exec())
