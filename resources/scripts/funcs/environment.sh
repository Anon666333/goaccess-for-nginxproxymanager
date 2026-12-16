#!/bin/bash

#Exclude IPs
function exclude_ips() {
    echo -e "\nEXCLUDE IPS"
    echo "-------------------------------"    
    if [[ -z "${EXCLUDE_IPS}" ]]
    then
        echo "None"
    else
        ips=""

        echo $'\n' >> ${1}
        echo "#GOAN_EXCLUDE_IPS" >> ${1}
        IFS=','
        read -ra ADDR <<< "$EXCLUDE_IPS"
        for ip in "${ADDR[@]}"; do
            echo ${ip}
            echo "exclude-ip ${ip}" >> ${1}
        done
        unset IFS
    fi
}

#Set NGINX basic authentication
function nginx_basic_auth() {
    goan_auth_realm=off
    if [[ "${BASIC_AUTH,,}" == "true" ]]; then
        if [[ -z "$BASIC_AUTH_USERNAME" || -z "$BASIC_AUTH_PASSWORD" || "$BASIC_AUTH_USERNAME" == -* || "$BASIC_AUTH_USERNAME" == *:* ]]; then
            echo "BASIC_AUTH requires a valid username and a nonempty password." >&2
            return 1
        fi
        if ! printf '%s\n' "$BASIC_AUTH_PASSWORD" | htpasswd -i -cB -C 5 /opt/auth/.htpasswd "$BASIC_AUTH_USERNAME" >/dev/null ; then
            return 1
        fi
        goan_auth_realm=GoAccess
    elif [[ "${INVESTIGATION_REQUIRE_AUTH,,}" == "true" ]]; then
        echo "INVESTIGATION_REQUIRE_AUTH requires BASIC_AUTH=True." >&2
        return 1
    fi
}
#ADD DEBUGGING
function debug() {
    echo -e "\nDEBUG"
    echo "-------------------------------"
    if [[ "${DEBUG}" == "True" ]]
    then    
        echo "ON"
        echo "<!doctype html><html><head>" > ${2}
        echo "<title>GOAN - ${goan_version}</title>" >> ${2}
        echo "<style>body{font-family:Arial,sans-serif;}code{white-space:pre-wrap;}</style>" >> ${2}
        echo "</head><body><code>" >> ${2}
        sed -e 's/\&/\&amp;/g' -e 's/</\&lt;/g' -e 's/>/\&gt;/g' "$1" >> "$2"
        echo "</code></body></html>" >> ${2}
    else
        echo -e "OFF"
    fi
}

function set_geoip_database() {
    echo -e "\nSetting GeoIP Database"
    echo "-------------------------------"
    echo "DEFAULT"
    
    echo $'\n' >> ${1}
    echo "#GOAN_MAXMIND_DB" >> ${1}
    echo "geoip-database /goaccess-config/GeoLite2-City.mmdb" >> ${1}
    echo "geoip-database /goaccess-config/GeoLite2-ASN.mmdb" >> ${1}
    echo "geoip-database /goaccess-config/GeoLite2-Country.mmdb" >> ${1}
}

function runGoAccess(){
    goacess_options=(--num-tests=0 --no-global-config --addr=127.0.0.1)

    if [ -n "$HTML_REFRESH" ]; then
        if is_integer "$HTML_REFRESH"; then
            goacess_options+=("--html-refresh=${HTML_REFRESH}")
        else
            echo -e "Error: HTML_REFRESH does not contain an integer, ignoring.\n"
        fi
    fi

    if [ -n "$KEEP_LAST" ]; then
        if is_integer "$KEEP_LAST"; then
            goacess_options+=("--keep-last=${KEEP_LAST}")
        else
            echo -e "\nError: KEEP_LAST does not contain an integer, ignoring.\n"
        fi
    fi

    if [ -n "$PROCESSING_THREADS" ]; then
        if is_integer "$PROCESSING_THREADS"; then
            if [ "$PROCESSING_THREADS" -ge 1 ] && [ "$PROCESSING_THREADS" -le 6 ]; then
                goacess_options+=("--jobs=${PROCESSING_THREADS}")
            else
                echo -e "\nError: PROCESSING_THREADS must be between 1 and 6, ignoring.\n"
            fi
        else
            echo -e "\nError: PROCESSING_THREADS does not contain an integer, ignoring.\n"
        fi
    fi

    if [[ "${PERSIST}" == "True" ]]; then
        goacess_options+=("--persist")
    fi

    if [[ "${RESTORE}" == "True" ]]; then
        goacess_options+=("--restore")
    fi

    if [ -n "$DB_PATH" ]; then
        if [ -d "$DB_PATH" ]; then
            goacess_options+=("--db-path=$DB_PATH")
        else
            echo -e "\nError: DB_PATH does not point to a directory, ignoring.\n"
        fi
    fi

    if [[ "${DEBUG}" == "True" ]]; then
        /goaccess-debug/goaccess --addr=127.0.0.1 --debug-file=${goaccess_debug_file} --invalid-requests=${goaccess_invalid_file} --no-global-config --config-file=${goan_config} &
    else
        /goaccess/goaccess "${goacess_options[@]}" --config-file="$goan_config" &
    fi
    pids+=("$!")
}
