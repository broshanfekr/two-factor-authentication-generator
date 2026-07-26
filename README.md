After installing this package, you can create a virtual environment (assuming it is named `.py12`) and configure a shortcut command for easier execution.

```bash
# Create a virtual environment
python -m venv ~/.py12

# Create a command wrapper
mkdir -p ~/bin
nano ~/bin/tfa-gen
```

Add the following content:

```bash
#!/bin/bash

source ~/.py12/bin/activate
~/.py12/bin/tfa-gen "$@"
```

Make the script executable:

```bash
chmod +x ~/bin/tfa-gen
```

Ensure that `~/bin` is included in your `PATH`:

```bash
echo 'export PATH="$HOME/bin:$PATH"' >> ~/.bashrc
```
Then reload your current shell:
```bash
source ~/.bashrc
```
Or simply open a new terminal.

Now you can run the package directly without manually activating the virtual environment:

```bash
tfa-gen generate
```

or use any other available arguments:

```bash
tfa-gen <other_arguments>
```
