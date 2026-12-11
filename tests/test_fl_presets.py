# Unit tests for the FL model-preset system: catalog persistence (add/delete),
# authoritative server-side resolution, and that a chosen preset is actually
# injected into every peer's slips_p2p*.yaml at experiment start.
import json
import os

import pytest

import app

DEFAULT_IDS = ['fedavg', 'avgtune', 'small_random_fed',
               'larger_fed', 'trustfed', 'mean_with_closest', 'distfed']


@pytest.fixture(autouse=True)
def _fresh_presets():
    """Each test starts from the seeded defaults on a clean catalog file."""
    for _ in range(1):
        try:
            os.remove(app.PRESETS_PATH)
        except OSError:
            pass
    app.load_presets()  # reseed defaults to disk
    yield
    try:
        os.remove(app.PRESETS_PATH)
    except OSError:
        pass


def _valid(**over):
    base = {'id': 'x1', 'model_class': ['simple_mlp'], 'merge_rule': ['average'],
            'balancing': ['none'], 'finetune': [True]}
    base.update(over)
    return base


# --------------------------------------------------------------------------- #
# catalog + persistence
# --------------------------------------------------------------------------- #
def test_load_seeds_defaults_and_merge_rules():
    assert [p['id'] for p in app.load_presets()] == DEFAULT_IDS
    # self-referenced rules replaced the mislabeled "byzantine"
    assert 'byzantine' not in app.FL_MERGE_RULES
    assert 'blending' not in app.FL_MERGE_RULES
    assert 'mean_with_closest' in app.FL_MERGE_RULES
    assert 'proximity' in app.FL_MERGE_RULES
    assert 'distance_weighted' in app.FL_MERGE_RULES
    assert app.FL_BALANCING == ['weighting', 'undersample', 'none']


def test_upsert_add_persists_to_disk():
    ok, err = app.upsert_preset(_valid(id='mine'))
    assert ok and err == ''
    assert app.fl_preset_by_id('mine') is not None
    with open(app.PRESETS_PATH) as fh:
        assert any(p['id'] == 'mine' for p in json.load(fh))


def test_upsert_replaces_by_id():
    app.upsert_preset(_valid(id='x1', label='A', finetune=[True]))
    app.upsert_preset(_valid(id='x1', label='B', finetune=[False]))
    xs = [p for p in app.load_presets() if p['id'] == 'x1']
    assert len(xs) == 1 and xs[0]['label'] == 'B' and xs[0]['finetune'] == [False]


@pytest.mark.parametrize("bad", [
    {'id': 'b', 'model_class': ['nope'], 'merge_rule': ['average'],
     'balancing': ['none'], 'finetune': [True]},                      # bad model
    {'id': 'b', 'model_class': ['simple_mlp'], 'merge_rule': ['average'],
     'balancing': ['none'], 'finetune': ['yes']},                     # non-bool finetune
    {'id': 'b', 'model_class': ['simple_mlp'], 'merge_rule': ['average'],
     'balancing': [], 'finetune': [True]},                            # empty axis
    {'model_class': ['simple_mlp'], 'merge_rule': ['average'],
     'balancing': ['none'], 'finetune': [True]},                      # missing id
])
def test_upsert_rejects_invalid(bad):
    ok, err = app.upsert_preset(bad)
    assert not ok and err
    assert not os.path.exists(app.PRESETS_PATH) or \
        all(p.get('id') != 'b' for p in app.load_presets())


def test_delete_and_delete_all_is_respected():
    assert app.delete_preset('fedavg') is True
    assert all(p['id'] != 'fedavg' for p in app.load_presets())
    assert app.delete_preset('fedavg') is False          # already gone
    for p in list(app.load_presets()):
        app.delete_preset(p['id'])
    assert app.load_presets() == []                      # empty file, not reseeded


# --------------------------------------------------------------------------- #
# authoritative, bulletproof resolution
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize("sent,expect", [
    # mean_with_closest fixes merge+finetune; model selectable (R-L-H / RLRLH),
    # so an out-of-set model (simple_mlp) coerces to the first allowed (rp_mlp)
    ({'fl_preset': 'mean_with_closest', 'fl_model_class': 'simple_mlp',
      'fl_merge_rule': 'average', 'fl_balancing': 'none', 'fl_finetune': False},
     {'fl_preset': 'mean_with_closest', 'fl_model_class': 'random_projection_mlp',
      'fl_merge_rule': 'mean_with_closest', 'fl_balancing': 'weighting', 'fl_finetune': True}),
    # fedavg locks finetune OFF; a client cannot flip it on
    ({'fl_preset': 'fedavg', 'fl_finetune': True,
      'fl_model_class': 'simple_mlp', 'fl_balancing': 'none'},
     {'fl_preset': 'fedavg', 'fl_merge_rule': 'average',
      'fl_model_class': 'simple_mlp', 'fl_balancing': 'none', 'fl_finetune': False}),
    # "non-empty balancing" preset rejects none -> first allowed (weighting)
    ({'fl_preset': 'small_random_fed', 'fl_balancing': 'none'},
     {'fl_model_class': 'random_projection_mlp', 'fl_balancing': 'weighting',
      'fl_finetune': True}),
    # distfed pins the distance-weighted merge but leaves the model free
    # (simple_mlp stays selectable; an out-of-set merge coerces back)
    ({'fl_preset': 'distfed', 'fl_model_class': 'simple_mlp',
      'fl_merge_rule': 'average', 'fl_balancing': 'none'},
     {'fl_model_class': 'simple_mlp', 'fl_merge_rule': 'distance_weighted',
      'fl_balancing': 'weighting', 'fl_finetune': True}),
])
def test_preset_resolution_is_authoritative(sent, expect):
    d = app.normalize_experiment_def(sent)
    for k, v in expect.items():
        assert d[k] == v, f'{k}: {d[k]!r} != {v!r}'


def test_unknown_preset_falls_back_to_per_axis():
    d = app.normalize_experiment_def(
        {'fl_preset': 'does_not_exist', 'fl_model_class': 'simple_mlp',
         'fl_merge_rule': 'bad'})
    assert d['fl_preset'] == ''
    assert d['fl_model_class'] == 'simple_mlp'  # valid axis kept
    assert d['fl_merge_rule'] == ''             # invalid axis dropped to baked


def test_no_preset_keeps_everything_baked():
    d = app.normalize_experiment_def({})
    assert d['fl_preset'] == '' and d['fl_model_class'] == '' \
        and d['fl_balancing'] == '' and d['fl_finetune'] == ''


# --------------------------------------------------------------------------- #
# the chosen preset actually reaches the peer config ("into the image")
# --------------------------------------------------------------------------- #
class _Res:
    stdout = 'patched: /opt/StratosphereLinuxIPS/config/slips_p2p.yaml'
    stderr = ''


def _capture_overrides(monkeypatch, exp):
    calls = []
    monkeypatch.setattr(app, 'docker',
                        lambda args, *a, **k: (calls.append(list(args)) or _Res()))
    monkeypatch.setattr(app, '_slips_peer_containers', lambda env: ['peer1'])
    monkeypatch.setattr(app, '_record_event', lambda *a, **k: None)
    monkeypatch.setattr(app.time, 'sleep', lambda *a, **k: None)
    app._apply_fl_overrides({'experiment_def': app.normalize_experiment_def(exp)})
    patch = next(a[4] for a in calls if a and a[0] == 'exec')
    return patch, calls


def test_preset_values_are_injected_into_peer_yaml(monkeypatch):
    patch, calls = _capture_overrides(monkeypatch, {'fl_preset': 'mean_with_closest'})
    assert "model = 'random_projection_mlp'" in patch  # first of its model set
    assert "rule = 'mean_with_closest'" in patch
    assert "bal = 'weighting'" in patch
    assert "ft = 'true'" in patch
    assert 'set_key(txt, "balancing", bal)' in patch
    assert 'set_key(txt, "finetune_head", ft)' in patch
    assert ['restart', 'peer1'] in calls  # peer restarted so it re-reads config


def test_finetune_off_is_injected_not_skipped(monkeypatch):
    # the off case (fedavg) must write finetune_head: false, not silently skip
    patch, _ = _capture_overrides(
        monkeypatch, {'fl_preset': 'fedavg', 'fl_model_class': 'simple_mlp',
                      'fl_balancing': 'none'})
    assert "ft = 'false'" in patch
    assert 'set_key(txt, "finetune_head", ft)' in patch
