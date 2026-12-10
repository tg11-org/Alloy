# Python API

`alloyctl` is also a library: installers, launchers and build scripts import it instead of shelling out.

```python
from alloy.client.api import Client

c = Client("https://alloy.tg11.org")
files = c.pull("misery-loader", "stable", "C:/Games/MISERY/loader")
```

Every method that reads from the server verifies the signed metadata first and raises
{class}`~alloy.client.trust.TrustError` (a {class}`~alloy.metadata.MetadataError`) if anything does not check out.
Server errors raise {class}`~alloy.client.api.HTTPError`.

## Client

```{eval-rst}
.. autoclass:: alloy.client.api.Client
   :members:

.. autoclass:: alloy.client.api.PulledFile

.. autoexception:: alloy.client.api.HTTPError

.. autofunction:: alloy.client.api.export_bundle

.. autofunction:: alloy.client.api.find_token

.. autofunction:: alloy.client.api.token_dir

.. autofunction:: alloy.client.api.config_dir
```

## Offline bundles

```{eval-rst}
.. automodule:: alloy.client.bundle
   :members: verify, install, Verified
```

## Trust store

```{eval-rst}
.. autoclass:: alloy.client.trust.TrustStore
   :members: initialised, root, bootstrap, update_root, verify_timestamp, verify_manifest

.. autoexception:: alloy.client.trust.TrustError

.. autoexception:: alloy.metadata.MetadataError
```
