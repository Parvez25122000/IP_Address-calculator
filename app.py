from flask import Flask, render_template, request
import ipaddress
import re

app = Flask(__name__)

def analyze_ip(ip_str):
    """
    Analyze an IP address with subnet mask and return all relevant information.
    Supports formats like: 192.168.1.1/24 or 192.168.1.1 255.255.255.0
    """
    result = {
        'error': None,
        'ip_address': None,
        'subnet_mask': None,
        'cidr': None,
        'binary_ip': None,
        'binary_mask': None,
        'network_address': None,
        'broadcast_address': None,
        'first_usable': None,
        'last_usable': None,
        'total_addresses': None,
        'usable_addresses': None,
        'ip_class': None,
        'is_private': None,
        'binary_network': None,
        'binary_broadcast': None,
        'binary_first': None,
        'binary_last': None,
        'network_bits': None,
        'host_bits': None,
        'binary_ip_colored': None,
        'binary_mask_colored': None,
        'binary_network_colored': None,
        'binary_broadcast_colored': None,
        'binary_first_colored': None,
        'binary_last_colored': None,
    }
    
    try:
        # Clean input
        ip_str = ip_str.strip()
        
        # Handle different input formats
        if '/' in ip_str:
            # CIDR notation: 192.168.1.1/24
            network = ipaddress.ip_network(ip_str, strict=False)
            ip = ipaddress.ip_address(ip_str.split('/')[0])
        elif ' ' in ip_str:
            # Space separated: 192.168.1.1 255.255.255.0
            parts = ip_str.split()
            if len(parts) == 2:
                ip = ipaddress.ip_address(parts[0])
                mask = ipaddress.ip_address(parts[1])
                # Calculate prefix length from subnet mask
                mask_binary = ''.join(format(int(octet), '08b') for octet in str(mask).split('.'))
                prefix_length = mask_binary.count('1')
                network = ipaddress.ip_network(f"{ip}/{prefix_length}", strict=False)
            else:
                raise ValueError("Invalid format. Use IP/MASK or IP MASK")
        else:
            # Assume /24 if no mask provided
            network = ipaddress.ip_network(f"{ip_str}/24", strict=False)
            ip = ipaddress.ip_address(ip_str)
        
        # Get basic info
        result['ip_address'] = str(ip)
        result['subnet_mask'] = str(network.netmask)
        result['cidr'] = network.prefixlen
        result['network_address'] = str(network.network_address)
        result['broadcast_address'] = str(network.broadcast_address)
        
        # Calculate usable addresses
        if network.num_addresses > 2:
            hosts = list(network.hosts())
            result['first_usable'] = str(hosts[0])
            result['last_usable'] = str(hosts[-1])
            result['usable_addresses'] = len(hosts)
        elif network.num_addresses == 2:
            # /31 point-to-point - both addresses are usable
            result['first_usable'] = str(network.network_address)
            result['last_usable'] = str(network.broadcast_address)
            result['usable_addresses'] = 2
        else:
            # /32 - single address
            result['first_usable'] = str(network.network_address)
            result['last_usable'] = str(network.network_address)
            result['usable_addresses'] = 1
        
        result['total_addresses'] = network.num_addresses
        
        # Add network/host bit counts
        result['network_bits'] = network.prefixlen
        result['host_bits'] = 32 - network.prefixlen
        
        # Binary conversions with plain formatting
        def ip_to_binary(ip_obj):
            """Convert IP to binary with dots for readability"""
            binary = format(int(ip_obj), '032b')
            octets = [binary[i:i+8] for i in range(0, 32, 8)]
            return ' . '.join(octets)
        
        # Binary conversions with colored network/host portions
        def ip_to_binary_colored(ip_obj):
            """Convert IP to binary with HTML spans for network/host coloring"""
            binary = format(int(ip_obj), '032b')
            prefix_len = network.prefixlen
            
            # Build colored binary string
            colored_parts = []
            
            for i in range(4):
                start_bit = i * 8
                end_bit = start_bit + 8
                octet = binary[start_bit:end_bit]
                
                if start_bit >= prefix_len:
                    # Entire octet is host bits
                    colored_parts.append(f'<span class="host-bits">{octet}</span>')
                elif end_bit <= prefix_len:
                    # Entire octet is network bits
                    colored_parts.append(f'<span class="network-bits">{octet}</span>')
                else:
                    # Octet contains both network and host bits
                    split_point = prefix_len - start_bit
                    network_part = octet[:split_point]
                    host_part = octet[split_point:]
                    colored_parts.append(
                        f'<span class="network-bits">{network_part}</span>'
                        f'<span class="host-bits">{host_part}</span>'
                    )
            
            return ' . '.join(colored_parts)
        
        # Plain binary representations
        result['binary_ip'] = ip_to_binary(ip)
        result['binary_mask'] = ip_to_binary(network.netmask)
        result['binary_network'] = ip_to_binary(network.network_address)
        result['binary_broadcast'] = ip_to_binary(network.broadcast_address)
        
        if result['first_usable']:
            first_ip = ipaddress.ip_address(result['first_usable'])
            result['binary_first'] = ip_to_binary(first_ip)
        
        if result['last_usable']:
            last_ip = ipaddress.ip_address(result['last_usable'])
            result['binary_last'] = ip_to_binary(last_ip)
        
        # Colored binary representations
        result['binary_ip_colored'] = ip_to_binary_colored(ip)
        result['binary_mask_colored'] = ip_to_binary_colored(network.netmask)
        result['binary_network_colored'] = ip_to_binary_colored(network.network_address)
        result['binary_broadcast_colored'] = ip_to_binary_colored(network.broadcast_address)
        
        if result['first_usable']:
            first_ip = ipaddress.ip_address(result['first_usable'])
            result['binary_first_colored'] = ip_to_binary_colored(first_ip)
        
        if result['last_usable']:
            last_ip = ipaddress.ip_address(result['last_usable'])
            result['binary_last_colored'] = ip_to_binary_colored(last_ip)
        
        # Determine IP class
        first_octet = int(str(ip).split('.')[0])
        if 1 <= first_octet <= 126:
            result['ip_class'] = 'A'
        elif 128 <= first_octet <= 191:
            result['ip_class'] = 'B'
        elif 192 <= first_octet <= 223:
            result['ip_class'] = 'C'
        elif 224 <= first_octet <= 239:
            result['ip_class'] = 'D (Multicast)'
        elif 240 <= first_octet <= 255:
            result['ip_class'] = 'E (Reserved)'
        
        result['is_private'] = network.is_private
        
    except ValueError as e:
        result['error'] = f"Invalid IP address or format: {str(e)}"
    except Exception as e:
        result['error'] = f"Error analyzing IP: {str(e)}"
    
    return result

@app.route('/', methods=['GET', 'POST'])
def index():
    result = None
    error = None
    
    if request.method == 'POST':
        ip_input = request.form.get('ip_address', '').strip()
        if ip_input:
            result = analyze_ip(ip_input)
            if result.get('error'):
                error = result['error']
        else:
            error = "Please enter an IP address"
    
    # Sample examples for the form
    examples = [
        '192.168.1.1/24',
        '10.0.0.1 255.255.255.0',
        '172.16.0.1/16',
        '8.8.8.8/28',
        '192.168.1.0 255.255.255.252',
    ]
    
    return render_template('index.html', result=result, error=error, examples=examples)

if __name__ == '__main__':
    app.run(debug=True, host='0.0.0.0', port=5000)