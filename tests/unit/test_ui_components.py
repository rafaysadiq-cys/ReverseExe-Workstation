"""
Unit tests for ReverseX adapted UI components:
- GridBackgroundWidget (lucas_5777/fluffy-chipmunk-60)
- BurgerToggle (3bdel3ziz-T/angry-grasshopper-50)
- RadialBladeSpinner (mrhyddenn/black-bullfrog-16)
- PillButton (media_1795629069514_d25f7cf5.png)
- PillSearchInput (ahmedyasserdev/funny-treefrog-48)
"""

import sys
import os
import pytest
from PySide6.QtWidgets import QApplication

from reversex.ui.components.grid_background import GridBackgroundWidget
from reversex.ui.components.burger_toggle import BurgerToggle
from reversex.ui.components.radial_spinner import RadialBladeSpinner
from reversex.ui.components.pill_button import PillButton
from reversex.ui.components.pill_search import PillSearchInput


@pytest.fixture(scope="session")
def qapp():
    os.environ["QT_QPA_PLATFORM"] = "offscreen"
    app = QApplication.instance()
    if app is None:
        app = QApplication(sys.argv)
    yield app


def test_grid_background_widget(qapp):
    grid = GridBackgroundWidget(grid_size=55)
    assert grid.grid_size == 55
    grid.resize(400, 300)
    grid.repaint()


def test_burger_toggle_button(qapp):
    btn = BurgerToggle()
    assert btn.isCheckable() is True
    assert btn.isChecked() is False
    btn.setChecked(True)
    assert btn.isChecked() is True
    btn.repaint()


def test_radial_blade_spinner(qapp):
    spinner = RadialBladeSpinner(size=24)
    assert spinner.blade_count == 12
    spinner.start()
    assert spinner.isVisible() is True
    assert spinner.timer.isActive() is True
    spinner._on_tick()
    assert spinner.step == 1
    spinner.repaint()
    spinner.stop()
    assert spinner.isVisible() is False
    assert spinner.timer.isActive() is False


def test_pill_button(qapp):
    btn = PillButton("Test Action", is_primary=False)
    assert btn.text() == "Test Action"
    assert btn.is_primary is False
    btn.set_primary(True)
    assert btn.is_primary is True
    btn.repaint()


def test_pill_search_input(qapp):
    search = PillSearchInput("Search routines...")
    assert search.placeholderText() == "Search routines..."
    assert search.isClearButtonEnabled() is True
    search.setText("main")
    assert search.text() == "main"


def test_branding_logo_and_widgets(qapp):
    from reversex.ui.branding import get_logo_pixmap, get_app_icon, LogoBannerWidget, HeroLogoWidget

    pix = get_logo_pixmap(64, 64)
    assert not pix.isNull()
    assert pix.width() == 64
    assert pix.height() > 0

    icon = get_app_icon()
    assert not icon.isNull()

    banner = LogoBannerWidget(icon_size=28)
    assert banner.lbl_title.text() == "ReverseExe"
    banner.repaint()

    hero = HeroLogoWidget(size=80)
    assert hero.width() > 80
    hero.repaint()

