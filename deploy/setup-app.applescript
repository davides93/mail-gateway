-- «Configura Mail Gateway»: compilata (di root) da install.sh / upgrade.sh. Chiede l'autorizzazione
-- di amministratore e apre la pagina di configurazione nel browser.
-- Non contiene percorsi di dati personali né segreti.
try
	with timeout of 180 seconds
		do shell script "'/Library/Application Support/mailgw/app/setup-ui.sh'" with prompt "Configura Mail Gateway: autorizza l'apertura della pagina di configurazione (caselle e strumenti dei bot)." with administrator privileges
	end timeout
on error errMsg number errNum
	-- -128: hai premuto Annulla.
	if errNum is not -128 then display alert "Configura Mail Gateway" message errMsg as warning
end try
